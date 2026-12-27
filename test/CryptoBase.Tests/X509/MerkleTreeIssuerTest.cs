using CryptoBase.Abstractions.Signatures;
using CryptoBase.Signatures.Ecdsa;
using CryptoBase.Tests.Signatures;
using CryptoBase.X509;
using System.Globalization;
using static CryptoBase.Tests.TestUtils;
using static CryptoBase.Tests.X509.TestMerkleTreeProof;
using static CryptoBase.Tests.X509.TestPki;
using static CryptoBase.Tests.X509.X509TestUtils;

namespace CryptoBase.Tests.X509;

// How a relying party that knows no landmark verifies the certificates of a Merkle Tree CA: draft-ietf-plants-merkle-tree-certs-09, Secs. 5.3.1, 7.2 and 7.3.
// Unless a test says otherwise, log 1 of the CA 32473.1 has 13 entries, and the certificate is that of entry 5, proven in the subtree [4, 8).
internal sealed class MerkleTreeIssuerTest
{
	private static readonly CertificateAlgorithmPolicy Default = CertificateAlgorithmPolicy.Default;

	[Test]
	[Arguments(SignatureAlgorithm.EcdsaSha256)]
	[Arguments(SignatureAlgorithm.RsaPssSha256)]
	[Arguments(SignatureAlgorithm.Ed25519)]
	[Arguments(SignatureAlgorithm.MLDsa44)]
	public async Task AcceptsWhatTheAuthoritySigned(SignatureAlgorithm algorithm)
	{
		using TestMerkleTreeAuthority ca = new(algorithm: algorithm);
		TestMerkleTreeLog log = new(ca, size: 13);
		int withExtension = log.Add(LeafTemplate(), 0x12, 0x34, 0x00, 0x01, 0xFF);
		MerkleTreeIssuer issuer = ca.CreateIssuer(ca.Trust());

		using (Assert.Multiple())
		{
			await Assert.That(CheckCosigners(issuer)).IsNull();
			await Assert.That(Check(issuer, log.Issue(5, 4, 8, ca))).IsNull();
			await Assert.That(Check(issuer, log.Issue(0, 0, 1, ca))).IsNull();
			await Assert.That(Check(issuer, log.Issue(withExtension, 0, withExtension + 1, ca))).IsNull();
		}
	}

	// A CosignedSubtree (Sec. 5.3.1) written out: the label, the name of the cosigner 32473.1, the timestamp, the name of log 1 of the CA 32473.1, the start, the end and the hash.
	[Test]
	public async Task VerifiesASignatureOfTheStructureOfTheDraft()
	{
		byte[] hash = CreateDeterministicSource(32);
		byte[] cosignedSubtree = Convert.FromHexString(
			"737562747265652F76310A00" +
			"17" + "6F69642F312E332E362E312E342E312E" + "33323437332E31" +
			"0102030405060708" +
			"1B" + "6F69642F312E332E362E312E342E312E" + "33323437332E312E302E31" +
			"1112131415161718" +
			"2122232425262728" +
			Convert.ToHexString(hash));
		using TestMerkleTreeAuthority ca = new();
		byte[] signature = SignatureTestUtils.Sign(ca.Key, ca.Algorithm, cosignedSubtree);

		await Assert.That(ca.ToKey().Verify(TrustAnchorId.Parse("32473.1.0.1"), 0x0102030405060708, 0x1112131415161718, 0x2122232425262728, hash, signature)).IsTrue();
	}

	// Signatures by the key of the CA of something else than the subtree of the proof in its log, without a timestamp, and what is no signature.
	public static IEnumerable<Func<(string Case, Func<TestMerkleTreeAuthority, TestMerkleTreeLog, byte[]> Sign)>> OtherSignatures()
	{
		yield return static () => ("a timestamp", static (ca, log) => ca.Sign(log.Id, 1, 4, 8, log.Tree.Hash(4, 8)));
		yield return static () => ("another log", static (ca, log) => ca.Sign(TrustAnchorId.Parse("32473.1.0.2"), 0, 4, 8, log.Tree.Hash(4, 8)));
		yield return static () => ("a log of another CA", static (ca, log) => ca.Sign(TrustAnchorId.Parse("32473.2.0.1"), 0, 4, 8, log.Tree.Hash(4, 8)));
		yield return static () => ("another start", static (ca, log) => ca.Sign(log.Id, 0, 0, 8, log.Tree.Hash(4, 8)));
		yield return static () => ("another end", static (ca, log) => ca.Sign(log.Id, 0, 4, 7, log.Tree.Hash(4, 8)));
		yield return static () => ("another hash", static (ca, log) => ca.Sign(log.Id, 0, 4, 8, log.Tree.Hash(0, 4)));
		yield return static () => ("the ID of another cosigner", static (ca, log) => new TestMerkleTreeCosigner("32473.2", "A", key: ca.Key).Sign(log.Id, 0, 4, 8, log.Tree.Hash(4, 8)));
		yield return static () => ("another algorithm of the key", static (ca, log) => new TestMerkleTreeCosigner("32473.1", "A", SignatureAlgorithm.EcdsaSha384, ca.Key).Sign(log.Id, 0, 4, 8, log.Tree.Hash(4, 8)));
		yield return static () => ("a byte after the signature", static (ca, log) => [.. ca.Sign(log.Id, 0, 4, 8, log.Tree.Hash(4, 8)), 0]);
		yield return static () => ("nothing", static (_, _) => []);
		yield return static () => ("as many bytes as fit", static (_, _) => new byte[65535]);
	}

	[Test]
	[MethodDataSource(nameof(OtherSignatures))]
	public async Task RefusesASignatureOfAnythingElse(string @case, Func<TestMerkleTreeAuthority, TestMerkleTreeLog, byte[]> sign)
	{
		using TestMerkleTreeAuthority ca = new();
		TestMerkleTreeLog log = new(ca, size: 13);
		TestMerkleTreeProof proof = log.Prove(5, 4, 8).With((ca.Id.Encoded.ToArray(), sign(ca, log)));

		await AssertProblem(Check(ca.CreateIssuer(ca.Trust()), Decode(log.Assemble(5, proof))), CertificateValidationError.InvalidSignature, "no valid signature of the CA", @case);
	}

	// Sec. 5.4: the key of a Merkle Tree CA signs no TBSCertificate.
	[Test]
	public async Task RefusesACertificateThatTheKeyOfTheAuthoritySigned()
	{
		using TestMerkleTreeAuthority ca = new();
		Certificate certificate = Sign(LeafTemplate() with { SerialNumber = [1, 0, 0, 0, 0, 0, 5] }, ca.Id.EncodeName(), ca.Key, ca.Algorithm);

		using (Assert.Multiple())
		{
			await Assert.That(certificate.VerifySignature(ca.Key)).IsTrue();
			await AssertProblem(Check(ca.CreateIssuer(ca.Trust()), certificate), CertificateValidationError.InvalidSignature, "id-alg-mtcProof");
		}
	}

	// Changes of a certificate that the issuer accepts, in the order of the steps of Sec. 7.2 that refuse them; entry 10 is revoked.
	// Some would be refused by a later step too, with another error.
	public static IEnumerable<Func<(string Case, Func<CertificateParts, TestMerkleTreeProof, CertificateParts> Change, CertificateValidationError Error, string Text)>> Changes()
	{
		byte[] revoked = [0x02, 0x07, 1, 0, 0, 0, 0, 0, 10];
		byte[] noProof = [0x03, 0x01, 0x00];

		yield return () => ("another algorithm, and no MTCProof", (fields, _) => WithAlgorithm(fields, CertificateParts.EcdsaSha384) with { SignatureValue = noProof }, CertificateValidationError.InvalidSignature, "id-alg-mtcProof");
		yield return static () => ("parameters of the algorithm", static (fields, _) => WithAlgorithm(fields, Sequence(Oid(MtcProofOid), [0x05, 0x00])), CertificateValidationError.InvalidSignature, "id-alg-mtcProof");
		yield return () => ("no MTCProof, and a revoked serial number", (fields, _) => fields with { SerialNumber = revoked, SignatureValue = noProof }, CertificateValidationError.Malformed, "MTCProof");
		yield return static () => ("a byte after the MTCProof", static (fields, proof) => fields with { SignatureValue = Tlv(0x03, [0x00], proof.Encode(), [0x00]) }, CertificateValidationError.Malformed, "MTCProof");
		yield return static () => ("a serial number of log 0, which is revoked", static (fields, _) => fields with { SerialNumber = [0x02, 0x01, 5] }, CertificateValidationError.InvalidSignature, "serial number");
		yield return () => ("a revoked serial number, outside of the subtree", (fields, _) => fields with { SerialNumber = revoked }, CertificateValidationError.Revoked, "revoked");
		yield return static () => ("an entry outside of the subtree", static (fields, _) => fields with { SerialNumber = [0x02, 0x07, 1, 0, 0, 0, 0, 0, 8] }, CertificateValidationError.InvalidSignature, "does not evaluate");
		yield return static () => ("an interval that is no subtree", static (fields, proof) => WithProof(fields, proof with { Start = 5 }), CertificateValidationError.InvalidSignature, "does not evaluate");
		yield return static () => ("a hash too few in the inclusion proof", static (fields, proof) => WithProof(fields, proof with { InclusionProof = proof.InclusionProof[..32] }), CertificateValidationError.InvalidSignature, "does not evaluate");
		yield return static () => ("another hash in the inclusion proof", static (fields, proof) => WithProof(fields, proof with { InclusionProof = Flip(proof.InclusionProof, 32) }), CertificateValidationError.InvalidSignature, "no valid signature of the CA");
		yield return static () => ("another entry of the subtree", static (fields, _) => fields with { SerialNumber = [0x02, 0x07, 1, 0, 0, 0, 0, 0, 4] }, CertificateValidationError.InvalidSignature, "no valid signature of the CA");
		yield return static () => ("a log entry extension", static (fields, proof) => WithProof(fields, proof with { Extensions = [0x00, 0x00, 0x00, 0x00] }), CertificateValidationError.InvalidSignature, "no valid signature of the CA");
		yield return static () => ("another issuer", static (fields, _) => fields with { Issuer = Name("CN=Issuer") }, CertificateValidationError.InvalidSignature, "no valid signature of the CA");
		yield return static () => ("another validity period", static (fields, _) => fields with { Validity = Sequence(Time(Now), Time(Now.AddDays(1))) }, CertificateValidationError.InvalidSignature, "no valid signature of the CA");
		yield return static () => ("another subject", static (fields, _) => fields with { Subject = Name("CN=Subject") }, CertificateValidationError.InvalidSignature, "no valid signature of the CA");
		yield return static () => ("another key", static (fields, _) => fields with { SubjectPublicKeyInfo = Flip(fields.SubjectPublicKeyInfo, fields.SubjectPublicKeyInfo.Length - 1) }, CertificateValidationError.InvalidSignature, "no valid signature of the CA");
		yield return static () => ("no extensions", static (fields, _) => fields with { AfterSubjectPublicKeyInfo = [] }, CertificateValidationError.InvalidSignature, "no valid signature of the CA");
	}

	[Test]
	[MethodDataSource(nameof(Changes))]
	public async Task RefusesAChangedCertificate(string @case, Func<CertificateParts, TestMerkleTreeProof, CertificateParts> change, CertificateValidationError error, string text)
	{
		using TestMerkleTreeAuthority ca = new();
		TestMerkleTreeLog log = new(ca, size: 13);
		MerkleTreeIssuer issuer = ca.CreateIssuer(new MerkleTreeAuthority(ca.Id, ca.PublicKeyInfo, ca.Algorithm, MerkleTreeCosignerPolicy.AuthorityOnly) { RevokedSerialNumbers = [MerkleTreeSerialNumberRange.FromLog(1, 10, 10)] });
		TestMerkleTreeProof proof = log.Prove(5, 4, 8, ca);
		CertificateParts fields = log.Assemble(5, proof);

		using (Assert.Multiple())
		{
			await Assert.That(Check(issuer, Decode(fields))).IsNull();
			await AssertProblem(Check(issuer, Decode(change(fields, proof))), error, text, @case);
		}
	}

	// What Certificate refuses, so that the issuer need not look for it: a signature field of the TBSCertificate other than the outer algorithm (Sec. 7.2, step 1), and a signature value that is not a multiple of 8 bits (step 2).
	[Test]
	public async Task LeavesToTheDecoderWhatItRefuses()
	{
		using TestMerkleTreeAuthority ca = new();
		TestMerkleTreeLog log = new(ca, size: 13);
		TestMerkleTreeProof proof = log.Prove(5, 4, 8, ca);
		CertificateParts fields = log.Assemble(5, proof);
		byte[] withParameters = Sequence(Oid(MtcProofOid), [0x05, 0x00]);

		using (Assert.Multiple())
		{
			await Assert.That(() => Decode(fields with { InnerSignature = withParameters })).ThrowsExactly<ArgumentException>();
			await Assert.That(() => Decode(fields with { OuterSignature = withParameters })).ThrowsExactly<ArgumentException>();
			await Assert.That(() => Decode(fields with { SignatureValue = Tlv(0x03, [0x01], proof.Encode(), [0x00]) })).ThrowsExactly<ArgumentException>();
		}
	}

	// A serial number is (log_number << 48) | index (Sec. 6.2), so that from log 32768 on its INTEGER starts with a zero byte.
	[Test]
	[Arguments(1, "01000000000005")]
	[Arguments(32767, "7FFF000000000005")]
	[Arguments(32768, "008000000000000005")]
	[Arguments(65535, "00FFFF000000000005")]
	public async Task AcceptsTheSerialNumbersOfEveryLog(int logNumber, string serialNumber)
	{
		await Assert.That(CheckSerialNumber(logNumber, serialNumber)).IsNull();
	}

	// Those of a negative or of a longer number would be that of the entry if they were extended or cut to 64 bits.
	[Test]
	[Arguments("no log number", 1, "05")]
	[Arguments("the greatest one of log 0", 1, "00FFFFFFFFFFFF")]
	[Arguments("a negative one of 64 bits", 32768, "8000000000000005")]
	[Arguments("a negative one of fewer bits", 65535, "FF000000000005")]
	[Arguments("one of 65 bits", 1, "010001000000000005")]
	[Arguments("one of 72 bits", 32768, "00808000000000000005")]
	public async Task RefusesASerialNumberOfNoLog(string @case, int logNumber, string serialNumber)
	{
		await AssertProblem(CheckSerialNumber(logNumber, serialNumber), CertificateValidationError.InvalidSignature, "serial number", @case);
	}

	// Sec. 7.5: by the ranges that the relying party has, and by the serial numbers that the certificate of the CA allows.
	[Test]
	public async Task RefusesARevokedSerialNumber()
	{
		using TestMerkleTreeAuthority ca = new();
		TestMerkleTreeLog log = new(ca, size: 13);
		MerkleTreeIssuer[] issuers =
		[
			ca.CreateIssuer(new MerkleTreeAuthority(ca.Id, ca.PublicKeyInfo, ca.Algorithm, MerkleTreeCosignerPolicy.AuthorityOnly) { RevokedSerialNumbers = [MerkleTreeSerialNumberRange.FromLog(1, 5, 5)] }),
			ca.CreateIssuer(new MerkleTreeAuthority(ca.CreateCertificate(minSerial: 0x0001_0000_0000_0006), MerkleTreeCosignerPolicy.AuthorityOnly))
		];

		using (Assert.Multiple())
		{
			foreach (MerkleTreeIssuer issuer in issuers)
			{
				await AssertProblem(Check(issuer, log.Issue(5, 4, 8, ca)), CertificateValidationError.Revoked, "revoked");
				await Assert.That(Check(issuer, log.Issue(6, 4, 8, ca))).IsNull();
			}
		}
	}

	// Sec. 5.2.1: an entry has at most 65535 bytes; a longer one is refused though the CA has it in its log and signed.
	[Test]
	public async Task RefusesAnEntryThatIsTooLong()
	{
		using TestMerkleTreeAuthority ca = new();
		TestMerkleTreeLog log = new(ca);
		int index = log.Add(LeafTemplate(new CertificateExtension("1.3.6.1.4.1.99999.1", false, new byte[65536])));

		await AssertProblem(Check(ca.CreateIssuer(ca.Trust()), log.Issue(index, 0, 1, ca)), CertificateValidationError.InvalidSignature, "65535 bytes");
	}

	// The ID of the CA has 30 bytes, which leaves two for the 0 and the number of a log, and so too few for log 128.
	[Test]
	public async Task RefusesALogWhoseIdWouldBeTooLong()
	{
		using TestMerkleTreeAuthority ca = new(string.Join('.', Enumerable.Repeat("127", 30)));
		TestMerkleTreeLog log = new(ca, 127, 13);
		MerkleTreeIssuer issuer = ca.CreateIssuer(ca.Trust());
		CertificateParts fields = log.Assemble(5, log.Prove(5, 4, 8, ca));

		using (Assert.Multiple())
		{
			await Assert.That(Check(issuer, Decode(fields))).IsNull();
			await AssertProblem(Check(issuer, Decode(fields with { SerialNumber = [0x02, 0x08, 0x00, 128, 0, 0, 0, 0, 0, 5] })), CertificateValidationError.InvalidSignature, "longer than 32 bytes");
		}
	}

	// Every choice of signers among the CA, two cosigners of A, one of B, one of C and one of the operator of the CA, against the definition of the policy (Sec. 7.3).
	// It asks no more than it needs to know: the CA first, and then, while operators are missing, cosigners of operators that do not count yet, each once.
	[Test]
	public async Task RequiresTheAuthorityAndEnoughOtherOperators()
	{
		using TestMerkleTreeAuthority ca = new();
		using TestMerkleTreeCosigner a1 = new("32473.21", "A");
		using TestMerkleTreeCosigner b = new("32473.22", "B");
		using TestMerkleTreeCosigner own = new("32473.23", ca.OperatorName);
		using TestMerkleTreeCosigner a2 = new("32473.24", "A");
		using TestMerkleTreeCosigner c = new("32473.25", "C");
		TestMerkleTreeCosigner[] cosigners = [a1, b, own, a2, c];
		TestMerkleTreeCosigner[] all = [ca, .. cosigners];
		List<string> wrong = [];

		for (int required = 0; required <= 3; ++required)
		{
			MerkleTreeIssuer issuer = ca.CreateIssuer(ca.Trust(required, cosigners), cosigners);

			for (int choice = 0; choice < 1 << all.Length; ++choice)
			{
				HashSet<TestMerkleTreeCosigner> signers = [.. all.Where((_, i) => (choice >> i & 1) is not 0)];
				List<TestMerkleTreeCosigner> asked = [];
				bool needless = false;

				string? missing = issuer.FindMissingSignatures(Default, key =>
				{
					TestMerkleTreeCosigner cosigner = all.Single(candidate => candidate.Id.Equals(key.Id));
					HashSet<string> counted = [.. asked.Where(signers.Contains).Select(static signer => signer.OperatorName)];
					needless |= asked is [] ? cosigner != ca : asked.Contains(cosigner) || !counted.Contains(ca.OperatorName) || counted.Contains(cosigner.OperatorName) || counted.Count > required;
					asked.Add(cosigner);
					return signers.Contains(cosigner);
				});

				int operators = signers.Select(static signer => signer.OperatorName).Where(name => name != ca.OperatorName).Distinct().Count();
				string? expected = !signers.Contains(ca) ? "no valid signature of the CA" : operators < required ? $"valid signatures of cosigners of only {operators} of the {required} other operators that the policy of the CA requires" : null;

				if (missing != expected || needless)
				{
					wrong.Add($"{required} required, signed by {Ids(signers)}: asked {Ids(asked)}, missing {missing}");
				}
			}
		}

		await Assert.That(wrong).IsEmpty();

		static string Ids(IEnumerable<TestMerkleTreeCosigner> cosigners)
		{
			return string.Join(", ", cosigners.Select(static cosigner => cosigner.Id));
		}
	}

	// Two operators other than that of the CA are required, of A, whose two cosigners have its name in another case, and B, whose cosigner has an ID as long as an ID can be.
	// An invalid signature is that of a checkpoint, which has a timestamp.
	[Test]
	public async Task CountsValidSignaturesOfTheCosignersThatItKnows()
	{
		using TestMerkleTreeAuthority ca = new();
		using TestMerkleTreeCosigner a1 = new("32473.2.1", "A");
		using TestMerkleTreeCosigner a2 = new("32473.2.2", "a");
		using TestMerkleTreeCosigner b = new(string.Join('.', Enumerable.Repeat("127", 32)), "B");
		using TestMerkleTreeCosigner own = new("32473.3", ca.OperatorName);
		TestMerkleTreeCosigner[] cosigners = [a1, a2, b, own];
		TestMerkleTreeLog log = new(ca, size: 13);
		MerkleTreeIssuer issuer = ca.CreateIssuer(ca.Trust(2, cosigners), cosigners);

		// The IDs are no trust anchor IDs, or those of nobody, such as that of the CA without its last byte, with another one, and with one more.
		(byte[], byte[])[] unknown = [([0x00], []), ([0x80], [1]), ([0x81, 0xFD, 0x59], [2]), ([0x81, 0xFD, 0x59, 0x7F], [3]), ([0x81, 0xFD, 0x59, 0x01, 0x00], [4]), ([.. Enumerable.Repeat((byte)0xFF, 255)], new byte[65535])];

		(string Case, TestMerkleTreeProof Proof, string? Missing)[] cases =
		[
			("the CA, A and B", Prove(ca, a1, b), null),
			("the CA, A and B among unknown cosigners", Prove(ca, a1, b).With(unknown), null),
			("the CA and B, and an invalid one and a valid one of A", Prove(ca, a2, b).With(Invalid(a1)), null),
			("nobody", Prove(), "no valid signature of the CA"),
			("unknown cosigners", Prove().With(unknown), "no valid signature of the CA"),
			("A and B", Prove(a1, a2, b), "no valid signature of the CA"),
			("A and B, and an invalid one of the CA", Prove(a1, a2, b).With(Invalid(ca)), "no valid signature of the CA"),
			("the CA, and A twice", Prove(ca, a1, a2), "only 1 of the 2"),
			("the CA and A, and unknown cosigners", Prove(ca, a1).With(unknown), "only 1 of the 2"),
			("the CA and A, and another cosigner of the operator of the CA", Prove(ca, a1, own), "only 1 of the 2"),
			("the CA and A, and an invalid one of B", Prove(ca, a1).With(Invalid(b)), "only 1 of the 2"),
			("the CA and A, and one of A as that of B", Prove(ca, a1).With((b.Id.Encoded.ToArray(), Prove(a2).Cosignatures[0].Signature)), "only 1 of the 2")
		];

		using (Assert.Multiple())
		{
			foreach ((string @case, TestMerkleTreeProof proof, string? missing) in cases)
			{
				(CertificateValidationError, string)? problem = Check(issuer, Decode(log.Assemble(5, proof)));

				if (missing is null)
				{
					await Assert.That(problem).IsNull().Because(@case);
				}
				else
				{
					await AssertProblem(problem, CertificateValidationError.InvalidSignature, missing, @case);
				}
			}
		}

		TestMerkleTreeProof Prove(params TestMerkleTreeCosigner[] signers)
		{
			return log.Prove(5, 4, 8, signers);
		}

		(byte[], byte[]) Invalid(TestMerkleTreeCosigner cosigner)
		{
			return (cosigner.Id.Encoded.ToArray(), cosigner.Sign(log.Id, 1, 4, 8, log.Tree.Hash(4, 8)));
		}
	}

	// A peer chooses how many cosigners a proof names, in the 2^24-1 bytes that it has for them; the CA comes after all of these.
	[Test]
	public async Task AllocatesNothingForUnknownCosigners()
	{
		const int count = 100_000;
		using TestMerkleTreeAuthority ca = new();
		TestMerkleTreeLog log = new(ca, size: 13);
		MerkleTreeIssuer issuer = ca.CreateIssuer(ca.Trust());
		TestMerkleTreeProof proof = log.Prove(5, 4, 8, ca);
		IEnumerable<(byte[], byte[])> unknown = Enumerable.Range(0, count).Select(static i => (Integer(3, (ulong)i), (byte[])[0xA5]));
		Certificate certificate = Decode(log.Assemble(5, proof with { Cosignatures = [.. unknown, .. proof.Cosignatures] }));

		PathProblem? problem = CheckCertificate();
		long before = GC.GetAllocatedBytesForCurrentThread();
		problem ??= CheckCertificate();
		long allocated = GC.GetAllocatedBytesForCurrentThread() - before;

		using (Assert.Multiple())
		{
			await Assert.That(problem).IsNull();
			await Assert.That(allocated).IsLessThan(count);
		}

		PathProblem? CheckCertificate()
		{
			return issuer.CheckCertificate(certificate, MerkleTreeLandmarks.Empty, Now, Default);
		}
	}

	// The policies, with the operators whose signatures are worth a look under each, its problem with the cosigners, if any, and what the signatures of everyone lack then.
	public static IEnumerable<Func<(string Case, SignatureAlgorithm Algorithm, int RequiredOperators, CertificateAlgorithmPolicy Policy, string Asked, string? Problem, string Missing)>> Policies()
	{
		yield return static () => ("the default", SignatureAlgorithm.EcdsaSha256, 3, Default, "CA A B C", null, "");
		yield return static () => ("issuers with keys of the type of the CA, which cosigners need not have", SignatureAlgorithm.EcdsaSha256, 3, new CertificateAlgorithmPolicy { IssuerKeyAlgorithms = [PublicKeyAlgorithm.EcP256] }, "CA A B C", null, "");
		yield return static () => ("issuers with keys of another type", SignatureAlgorithm.EcdsaSha256, 3, new CertificateAlgorithmPolicy { IssuerKeyAlgorithms = [PublicKeyAlgorithm.EcP384] }, "", "the CA has a key of the type EcP256", "no valid signature of the CA");
		yield return static () => ("longer RSA keys than that of the CA", SignatureAlgorithm.RsaPssSha256, 0, new CertificateAlgorithmPolicy { MinRsaKeySize = 3072 }, "", "the CA has an RSA key of 2048 bits", "no valid signature of the CA");
		yield return static () => ("other algorithms than that of the CA", SignatureAlgorithm.EcdsaSha256, 3, new CertificateAlgorithmPolicy { SignatureAlgorithms = [SignatureAlgorithm.RsaPssSha256, SignatureAlgorithm.Ed25519, SignatureAlgorithm.EcdsaSha384] }, "", "the CA signs with EcdsaSha256", "no valid signature of the CA");
		yield return static () => ("longer RSA keys than that of A, and the others are enough", SignatureAlgorithm.EcdsaSha256, 2, new CertificateAlgorithmPolicy { MinRsaKeySize = 3072 }, "CA B C", null, "");
		yield return static () => ("longer RSA keys than that of A, and the others are too few", SignatureAlgorithm.EcdsaSha256, 3, new CertificateAlgorithmPolicy { MinRsaKeySize = 3072 }, "CA B C", "the cosigner 32473.2 has an RSA key of 2048 bits", "only 2 of the 3");
		yield return static () => ("other algorithms than those of B and C", SignatureAlgorithm.EcdsaSha256, 2, new CertificateAlgorithmPolicy { SignatureAlgorithms = [SignatureAlgorithm.EcdsaSha256, SignatureAlgorithm.RsaPssSha256] }, "CA A", "the cosigner 32473.3 signs with Ed25519", "only 1 of the 2");
	}

	// The cosigner of A has an RSA key of 2048 bits, that of B signs with Ed25519, and that of C with a P-384 key.
	[Test]
	[MethodDataSource(nameof(Policies))]
	public async Task HoldsKeysAndAlgorithmsToThePolicy(string @case, SignatureAlgorithm algorithm, int requiredOperators, CertificateAlgorithmPolicy policy, string asked, string? problem, string missing)
	{
		using TestMerkleTreeAuthority ca = new(algorithm: algorithm);
		using TestMerkleTreeCosigner a = new("32473.2", "A", SignatureAlgorithm.RsaPssSha256);
		using TestMerkleTreeCosigner b = new("32473.3", "B", SignatureAlgorithm.Ed25519);
		using TestMerkleTreeCosigner c = new("32473.4", "C", SignatureAlgorithm.EcdsaSha384, EcdsaP384.GenerateKey());
		TestMerkleTreeLog log = new(ca, size: 13);
		MerkleTreeIssuer issuer = ca.CreateIssuer(ca.Trust(requiredOperators, a, b, c), a, b, c);
		Certificate certificate = log.Issue(5, 4, 8, ca, a, b, c);
		List<string> operators = [];

		issuer.FindMissingSignatures(policy, key =>
		{
			operators.Add(((TestMerkleTreeCosigner[])[ca, a, b, c]).Single(cosigner => cosigner.Id.Equals(key.Id)).OperatorName);
			return true;
		});

		using (Assert.Multiple())
		{
			await Assert.That(string.Join(' ', operators)).IsEqualTo(asked).Because(@case);

			if (problem is null)
			{
				await Assert.That(CheckCosigners(issuer, policy)).IsNull().Because(@case);
				await Assert.That(Check(issuer, certificate, policy)).IsNull().Because(@case);
			}
			else
			{
				await AssertProblem(CheckCosigners(issuer, policy), CertificateValidationError.WeakAlgorithm, problem, @case);
				await AssertProblem(Check(issuer, certificate, policy), CertificateValidationError.InvalidSignature, missing, @case);
			}
		}
	}

	// A key that the validator could not import, and one that does not sign with the algorithm that it is configured with.
	[Test]
	[Arguments(SignatureAlgorithm.EcdsaSha256, false, "has a key that the validator cannot import")]
	[Arguments(SignatureAlgorithm.Ed25519, true, "has a key that cannot sign with Ed25519")]
	public async Task CountsNobodyWhoseKeyCannotVerify(SignatureAlgorithm algorithm, bool imported, string reason)
	{
		using TestMerkleTreeAuthority ca = new();
		using TestMerkleTreeCosigner a = new("32473.2", "A");
		using TestMerkleTreeCosigner b = new("32473.3", "B");
		TestMerkleTreeLog log = new(ca, size: 13);
		Certificate certificate = log.Issue(5, 4, 8, ca, a, b);
		MerkleTreeCosignerKey keyOfA = Unusable(a);
		MerkleTreeIssuer withoutAuthority = new(ca.Trust(), Unusable(ca), []);
		MerkleTreeIssuer tooFew = new(ca.Trust(2, a, b), ca.ToKey(), [keyOfA, b.ToKey()]);
		MerkleTreeIssuer enough = new(ca.Trust(1, a, b), ca.ToKey(), [keyOfA, b.ToKey()]);

		using (Assert.Multiple())
		{
			await AssertProblem(CheckCosigners(withoutAuthority), CertificateValidationError.UnsupportedAlgorithm, $"the CA {reason}");
			await AssertProblem(Check(withoutAuthority, certificate), CertificateValidationError.InvalidSignature, "no valid signature of the CA");
			await AssertProblem(CheckCosigners(tooFew), CertificateValidationError.UnsupportedAlgorithm, $"the cosigner 32473.2 {reason}");
			await AssertProblem(Check(tooFew, certificate), CertificateValidationError.InvalidSignature, "only 1 of the 2");
			await Assert.That(CheckCosigners(enough)).IsNull();
			await Assert.That(Check(enough, certificate)).IsNull();
			await Assert.That(keyOfA.Verify(log.Id, 0, 4, 8, log.Tree.Hash(4, 8), a.Sign(log.Id, 0, 4, 8, log.Tree.Hash(4, 8)))).IsFalse();
		}

		MerkleTreeCosignerKey Unusable(TestMerkleTreeCosigner cosigner)
		{
			return new MerkleTreeCosignerKey(cosigner.Id, cosigner.PublicKeyInfo, algorithm, imported ? cosigner.Key : null);
		}
	}

	private static Certificate Decode(CertificateParts fields)
	{
		return Certificate.Decode(fields.Encode());
	}

	private static CertificateParts WithAlgorithm(CertificateParts fields, byte[] algorithm)
	{
		return fields with { InnerSignature = algorithm, OuterSignature = algorithm };
	}

	private static CertificateParts WithProof(CertificateParts fields, TestMerkleTreeProof proof)
	{
		return fields with { SignatureValue = Tlv(0x03, [0x00], proof.Encode()) };
	}

	private static (CertificateValidationError Error, string Text)? Check(MerkleTreeIssuer issuer, Certificate certificate, CertificateAlgorithmPolicy? policy = null)
	{
		return Format(issuer.CheckCertificate(certificate, MerkleTreeLandmarks.Empty, Now, policy ?? Default), "the certificate", "the CA");
	}

	private static (CertificateValidationError Error, string Text)? CheckCosigners(MerkleTreeIssuer issuer, CertificateAlgorithmPolicy? policy = null)
	{
		return Format(issuer.CheckCosigners(policy ?? Default), "the CA");
	}

	// The problem of a certificate of the log of a CA, which signed its subtree, with the given contents of its serial number.
	private static (CertificateValidationError Error, string Text)? CheckSerialNumber(int logNumber, string serialNumber)
	{
		using TestMerkleTreeAuthority ca = new();
		TestMerkleTreeLog log = new(ca, logNumber, 13);
		CertificateParts fields = log.Assemble(5, log.Prove(5, 4, 8, ca));
		return Check(ca.CreateIssuer(ca.Trust()), Decode(fields with { SerialNumber = Tlv(0x02, Convert.FromHexString(serialNumber)) }));
	}

	// The problem with the names in its text, which is a composite format string.
	private static (CertificateValidationError Error, string Text)? Format(PathProblem? problem, params object[] names)
	{
		return problem is { } found ? (found.Error, string.Format(CultureInfo.InvariantCulture, found.Text, names)) : null;
	}

	private static async Task AssertProblem((CertificateValidationError Error, string Text)? problem, CertificateValidationError error, string text, string? @case = null)
	{
		await Assert.That(problem?.Error).IsEqualTo(error).Because(@case ?? text);
		await Assert.That(problem?.Text).Contains(text).Because(@case ?? text);
	}
}
