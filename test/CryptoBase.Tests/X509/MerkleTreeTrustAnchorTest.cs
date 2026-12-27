using CryptoBase.Abstractions.Signatures;
using CryptoBase.Signatures;
using CryptoBase.Signatures.Ecdsa;
using CryptoBase.X509;
using System.Diagnostics;
using static CryptoBase.Tests.TestUtils;
using static CryptoBase.Tests.X509.MerkleTreePathTest;
using static CryptoBase.Tests.X509.TestPki;
using static CryptoBase.Tests.X509.X509TestUtils;

namespace CryptoBase.Tests.X509;

// The trust anchors of TrustAnchorCertificateValidator that are Merkle Tree CAs (draft-ietf-plants-merkle-tree-certs-09), and the trust anchor IDs of any (draft-ietf-tls-trust-anchor-ids-08).
internal sealed class MerkleTreeTrustAnchorTest
{
	// The CA of most tests, 32473.1, whose ID is this distinguished name: one attribute with a RELATIVE-OID.
	private static readonly TrustAnchorId AuthorityId = TrustAnchorId.Parse("32473.1");
	private static readonly byte[] AuthorityName = Sequence(Tlv(0x31, Sequence(Oid("1.3.6.1.5.5.7.25.3"), [0x0D, 0x04, 0x81, 0xFD, 0x59, 0x01])));

	private static readonly SubjectPublicKeyInfo AuthorityKey = CreateKey();
	private static readonly SubjectPublicKeyInfo CosignerKey = CreateKey();
	private static readonly SubjectPublicKeyInfo OtherKey = CreateKey();

	// A Merkle Tree CA with a cosigner of its own operator, 32473.2, which does not count for it.
	private static readonly MerkleTreeAuthority WithOwnCosigner = CreateAuthority(cosigners: [CreateCosigner(operatorName: "CA"), CreateCosigner("32473.4", CreateKey(), "Other")]);

	[Test]
	[Arguments(true)]
	[Arguments(false)]
	public async Task ATrustAnchorHasTheIdThatItIsGivenOrThatItsNameIs(bool isCertificate)
	{
		using Authority root = Authority.CreateRoot();
		using Authority named = root.CreateIntermediate(subject: AuthorityName);
		TrustAnchorId given = TrustAnchorId.Parse("32473.100");

		using (Assert.Multiple())
		{
			await Assert.That(CreateAnchor(named, isCertificate).Id).IsEqualTo(AuthorityId);
			await Assert.That(CreateAnchor(named, isCertificate, given).Id).IsSameReferenceAs(given);
			await Assert.That(CreateAnchor(root, isCertificate).Id).IsNull();
			await Assert.That(CreateAnchor(root, isCertificate, given).Id).IsSameReferenceAs(given);

			// The name alone makes no Merkle Tree CA.
			await Assert.That(CreateAnchor(named, isCertificate).MerkleTreeAuthority).IsNull();
		}
	}

	// A trust anchor given twice counts once, so the ID by which a peer learns of it must not depend on which of the two comes first.
	[Test]
	[Arguments(true)]
	[Arguments(false)]
	public async Task RefusesATrustAnchorGivenWithTwoIds(bool isCertificate)
	{
		using Authority root = Authority.CreateRoot();
		TrustAnchor authority = new(CreateAuthority());
		KeyLog log = new();

		using (Assert.Multiple())
		{
			// The index is that in the list of the caller, although the validator takes the Merkle Tree CAs first.
			foreach ((string? first, string? second) in ((string?, string?)[])[("32473.8", "32473.9"), ("32473.8", null), (null, "32473.8")])
			{
				await Assert.That(() => new TrustAnchorCertificateValidator([Create(first), Create(second), authority], log.Import)).ThrowsExactly<ArgumentException>().WithParameterName("trustAnchors").And.WithMessageContaining("The trust anchor at index 1 is the same as another one, but not its trust anchor ID").Because($"{first} and {second}");
			}

			await Assert.That(log.Disposals).IsEqualTo(log.Imports);

			using TrustAnchorCertificateValidator validator = new([Create("32473.8"), Create("32473.8")], log.Import);
			await AssertIds(validator.GetTrustAnchorIds(Now), "32473.8");
		}

		TrustAnchor Create(string? id)
		{
			return CreateAnchor(root, isCertificate, id is null ? null : TrustAnchorId.Parse(id));
		}
	}

	// The certificate is that of the reference implementation, which MerkleTreeAuthorityTest describes.
	[Test]
	[Arguments(true)]
	[Arguments(false)]
	public async Task AMerkleTreeCAIsATrustAnchorOfItsIdAndKey(bool hasCertificate)
	{
		Certificate certificate = ReadCertificate("mtc-authority.pem");
		MerkleTreeAuthority authority = hasCertificate ? new MerkleTreeAuthority(certificate, MerkleTreeCosignerPolicy.AuthorityOnly) : new MerkleTreeAuthority(AuthorityId, certificate.PublicKeyInfo, SignatureAlgorithm.MLDsa44, MerkleTreeCosignerPolicy.AuthorityOnly);
		TrustAnchor anchor = new(authority);

		using (Assert.Multiple())
		{
			await Assert.That(anchor.MerkleTreeAuthority).IsSameReferenceAs(authority);
			await Assert.That(anchor.Id).IsEqualTo(AuthorityId);
			await Assert.That(anchor.Subject).IsEquivalentTo(AuthorityName, CollectionOrdering.Matching);
			await Assert.That(anchor.PublicKeyInfo).IsSameReferenceAs(certificate.PublicKeyInfo);
			await Assert.That(anchor.Certificate).IsSameReferenceAs(hasCertificate ? certificate : null);
			await Assert.That(static () => new TrustAnchor(authority: null!)).ThrowsExactly<ArgumentNullException>();
		}
	}

	public static IEnumerable<Func<(string, TrustAnchor[], string)>> Conflicts()
	{
		yield return static () => ("the name of a CA", [new(AuthorityName, OtherKey), new(CreateAuthority())], "index 0 has an ID or a name that the Merkle Tree CA 32473.1 reserves");
		yield return static () => ("the name of a CA with another ID", [new(AuthorityName, OtherKey, TrustAnchorId.Parse("32473.8")), new(CreateAuthority())], "index 0 has an ID or a name that the Merkle Tree CA 32473.1 reserves");
		yield return static () => ("the ID of a CA", [new(Name("CN=Other"), OtherKey, AuthorityId), new(CreateAuthority())], "index 0 has an ID or a name that the Merkle Tree CA 32473.1 reserves");
		yield return static () => ("the ID of a landmark group", [new(CreateAuthority()), new(Name("CN=Other"), OtherKey, TrustAnchorId.Parse("32473.1.2.1.3"))], "index 1 has an ID or a name that the Merkle Tree CA 32473.1 reserves");
		yield return static () => ("the key of a CA", [new(CreateAuthority()), new(Name("CN=Other"), AuthorityKey)], "index 1 has the key of the Merkle Tree CA or cosigner 32473.1");
		yield return static () => ("the key of a cosigner", [new(WithOwnCosigner), new(Name("CN=Other"), CosignerKey)], "index 1 has the key of the Merkle Tree CA or cosigner 32473.2");
		yield return static () => ("two CAs with one ID", [new(CreateAuthority()), new(CreateAuthority())], "The ID 32473.1 of a Merkle Tree CA is one that another, 32473.1, reserves");
		yield return static () => ("a CA with an ID under that of another", [new(CreateAuthority("32473.1.2.1.3", OtherKey)), new(CreateAuthority())], "The ID 32473.1.2.1.3 of a Merkle Tree CA is one that another, 32473.1, reserves");
		yield return static () => ("a cosigner with another key", [new(WithOwnCosigner), new(CreateAuthority("32473.3", OtherKey, CreateCosigner(key: CreateKey())))], "The cosigner 32473.2 has another key or signature algorithm in the policy of 32473.3");
		yield return static () => ("a cosigner with another key, which counts for neither CA", [new(WithOwnCosigner), new(CreateAuthority("32473.3", OtherKey, CreateCosigner(key: CreateKey(), operatorName: "CA"), CreateCosigner("32473.5", CreateKey())))], "The cosigner 32473.2 has another key or signature algorithm in the policy of 32473.3");
		yield return static () => ("a cosigner with another algorithm", [new(WithOwnCosigner), new(CreateAuthority("32473.3", OtherKey, CreateCosigner(algorithm: SignatureAlgorithm.EcdsaSha384)))], "The cosigner 32473.2 has another key or signature algorithm in the policy of 32473.3");
		yield return static () => ("a cosigner with another operator", [new(WithOwnCosigner), new(CreateAuthority("32473.3", OtherKey, CreateCosigner()))], "The key of 32473.2 has two operator names, CA and Mirror");
		yield return static () => ("the key of a cosigner under another ID, with another operator", [new(WithOwnCosigner), new(CreateAuthority("32473.3", OtherKey, CreateCosigner("32473.5")))], "The key of 32473.5 has two operator names, CA and Mirror");
		yield return static () => ("the key of a CA as that of a cosigner with another operator", [new(CreateAuthority("32473.3", OtherKey, CreateCosigner(key: AuthorityKey))), new(CreateAuthority())], "The key of 32473.1 has two operator names, Mirror and CA");
		yield return static () => ("a cosigner with the ID of a CA", [new(WithOwnCosigner), new(CreateAuthority("32473.2", OtherKey))], "The ID 32473.2 of a cosigner of the Merkle Tree CA 32473.1 is one that another, 32473.2, reserves");
		yield return static () => ("a cosigner with an ID under that of a CA", [new(CreateAuthority("32473.2", OtherKey)), new(CreateAuthority(cosigners: CreateCosigner("32473.2.0.1")))], "The ID 32473.2.0.1 of a cosigner of the Merkle Tree CA 32473.1 is one that another, 32473.2, reserves");
	}

	// The key of a Merkle Tree CA signs no certificate (Sec. 5.4 of the draft), and that of a cosigner should have no other use (Sec. 5.3), so no ordinary trust anchor has one of them.
	// The CA reserves its ID and those under it (Sec. 5.1), so that none of them names another trust anchor or a cosigner.
	// The ID of a cosigner stands for one key and one algorithm (Sec. 5.3.3), and a key for one operator, which decides whether its signatures count, so the policies agree on both, even for a cosigner that does not count for the CA of one of them.
	// The message names what the caller changes, and no key is imported before it.
	[Test]
	[MethodDataSource(nameof(Conflicts))]
	public async Task RefusesTrustAnchorsThatConflictWithAMerkleTreeCA(string @case, TrustAnchor[] trustAnchors, string message)
	{
		await Assert.That(() => new TrustAnchorCertificateValidator(trustAnchors, static _ => throw new UnreachableException())).ThrowsExactly<ArgumentException>().WithParameterName("trustAnchors").And.WithMessageContaining(message).Because(@case);
	}

	// A Merkle Tree CA given twice counts once, with a certificate or without one, and a cosigner in the policies of two of them has one key, even if these have the name of its operator in another case.
	// The operator of the CAs has a cosigner too, which counts for neither, so that its key is not imported, and may be that of a CA (Sec. 5.3).
	[Test]
	public async Task ImportsAndDisposesEachKeyOnce()
	{
		using Authority root = Authority.CreateRoot();
		MerkleTreeAuthority withoutCertificate = CreateAuthority("32473.3", OtherKey, CreateCosigner("32473.5", AuthorityKey, "ca"), CreateCosigner(), CreateCosigner("32473.4", CreateKey(), "Other"));
		MerkleTreeAuthority withCertificate = new(CreateCertificate(AuthorityKey, AuthorityExtension()), new MerkleTreeCosignerPolicy([CreateCosigner(operatorName: "MIRROR")], 1), "CA");
		KeyLog log = new();
		TrustAnchorCertificateValidator validator = new([new TrustAnchor(withoutCertificate), new TrustAnchor(root.Certificate), new TrustAnchor(withCertificate), new TrustAnchor(withoutCertificate), new TrustAnchor(withCertificate)], log.Import);
		int imports = log.Imports;
		IReadOnlyList<TrustAnchorId> ids = validator.GetTrustAnchorIds(Now);
		int disposals = log.Disposals;
		validator.Dispose();
		validator.Dispose();

		using (Assert.Multiple())
		{
			// Those of the root, the two CAs and the two cosigners.
			await Assert.That(imports).IsEqualTo(5);
			await Assert.That(disposals).IsZero();
			await Assert.That(log.Disposals).IsEqualTo(5);
			await AssertIds(ids, "32473.1", "32473.3");
		}
	}

	// The keys are those of the CA, of its two cosigners and of the other trust anchor, in this order.
	[Test]
	[Arguments(1)]
	[Arguments(2)]
	[Arguments(3)]
	[Arguments(4)]
	public async Task DisposesTheKeysThatItImportedIfItsConstructorThrows(int failingImport)
	{
		using Authority root = Authority.CreateRoot();
		TrustAnchor[] trustAnchors = [new(CreateAuthority(cosigners: [CreateCosigner(), CreateCosigner("32473.4", OtherKey, "Other")])), new(root.Certificate)];
		KeyLog log = new();
		int calls = 0;

		using (Assert.Multiple())
		{
			await Assert.That(() => new TrustAnchorCertificateValidator(trustAnchors, info => ++calls == failingImport ? throw new InvalidOperationException("The importer failed.") : log.Import(info))).ThrowsExactly<InvalidOperationException>().WithMessage("The importer failed.");
			await Assert.That(log.Imports).IsEqualTo(failingImport - 1);
			await Assert.That(log.Disposals).IsEqualTo(log.Imports);
		}
	}

	// An ID tells a peer that a certificate of the trust anchor would be valid now, so one without a valid certificate, a key that the importer knows or one that the policy accepts is not named; the subjects do not depend on the time.
	[Test]
	public async Task NamesTheTrustAnchorsThatMayIssueAtTheTime()
	{
		using Authority valid = Authority.CreateRoot("CN=Valid");
		using Authority expired = Authority.CreateRoot("CN=Expired", notBefore: Now.AddDays(-30), notAfter: Now.AddDays(-2));
		using Authority unnamed = Authority.CreateRoot("CN=Unnamed");
		using Authority unimported = Authority.CreateRoot("CN=Unimported");
		using Authority refused = Authority.CreateP384Root();
		byte[] bare = Name("CN=A name and a key");
		byte[] another = Name("CN=Another key with the same ID");
		ReadOnlyMemory<byte> unimportedKey = unimported.Certificate.PublicKeyInfo.Encoded;
		TrustAnchor[] trustAnchors =
		[
			new(unnamed.Certificate),
			new(valid.Certificate, TrustAnchorId.Parse("32473.1.300")),
			new(expired.Certificate, TrustAnchorId.Parse("32473.3")),
			new(unimported.Certificate, TrustAnchorId.Parse("32473.4")),
			new(refused.Certificate, TrustAnchorId.Parse("32473.5")),
			new(bare, AuthorityKey, TrustAnchorId.Parse("32473.2")),
			new(another, OtherKey, TrustAnchorId.Parse("32473.2"))
		];
		using TrustAnchorCertificateValidator validator = new(trustAnchors, info => info.SequenceEqual(unimportedKey.Span) ? throw new NotSupportedException("Not this key.") : SignatureKey.ImportSubjectPublicKeyInfo(info))
		{
			AlgorithmPolicy = new CertificateAlgorithmPolicy { IssuerKeyAlgorithms = [PublicKeyAlgorithm.EcP256] }
		};

		using (Assert.Multiple())
		{
			// The shorter ID first, whatever its components: 32473.2 has 4 bytes, and 32473.1.300 has 6.
			await AssertIds(validator.GetTrustAnchorIds(Now), "32473.2", "32473.1.300");
			await AssertIds(validator.GetTrustAnchorIds(Now.AddDays(-10)), "32473.2", "32473.3");
			await AssertIds(validator.GetTrustAnchorIds(valid.Certificate.NotAfter.AddMilliseconds(999)), "32473.2", "32473.1.300");
			await AssertIds(validator.GetTrustAnchorIds(valid.Certificate.NotAfter.AddSeconds(1)), "32473.2");
			await Assert.That(validator.TrustAnchorSubjects).IsEquivalentTo([unnamed.Name, valid.Name, expired.Name, bare, another], ByteMemoryComparer.Instance, CollectionOrdering.Matching);
			await Assert.That(KeepsItsStore(validator.GetTrustAnchorIds(Now))).IsTrue();

			validator.Dispose();
			await Assert.That(() => validator.GetTrustAnchorIds(Now)).ThrowsExactly<ObjectDisposedException>();
		}
	}

	// Sec. 8 of the draft: a Merkle Tree CA has no place in certificate_authorities, and its ID is that of its standalone certificates, which it needs enough cosigners for.
	// A cosigner whose key cannot be imported does not count, and is no error.
	[Test]
	[Arguments(1, null, true)]
	[Arguments(1, "cosigner", true)]
	[Arguments(2, "cosigner", false)]
	[Arguments(1, "CA", false)]
	public async Task NamesAMerkleTreeCAByItsIdAlone(int requiredOperators, string? unimported, bool isNamed)
	{
		using Authority root = Authority.CreateRoot();
		MerkleTreeCosignerPolicy policy = new([CreateCosigner(), CreateCosigner("32473.4", OtherKey, "Other")], requiredOperators);
		Certificate certificate = CreateCertificate(AuthorityKey, AuthorityExtension());
		ReadOnlyMemory<byte> unimportedKey = unimported switch
		{
			"CA" => AuthorityKey.Encoded,
			"cosigner" => CosignerKey.Encoded,
			_ => default
		};
		using TrustAnchorCertificateValidator validator = new([new TrustAnchor(new MerkleTreeAuthority(certificate, policy, "CA")), new TrustAnchor(root.Certificate, TrustAnchorId.Parse("32473.3"))], info => info.SequenceEqual(unimportedKey.Span) ? throw new NotSupportedException("Not this key.") : SignatureKey.ImportSubjectPublicKeyInfo(info));

		using (Assert.Multiple())
		{
			await AssertIds(validator.GetTrustAnchorIds(Now), isNamed ? ["32473.1", "32473.3"] : ["32473.3"]);
			await Assert.That(validator.GetTrustAnchorIds(certificate.NotAfter.AddSeconds(1))).IsEmpty();
			await Assert.That(validator.TrustAnchorSubjects).IsEquivalentTo([root.Name], ByteMemoryComparer.Instance);
		}
	}

	public static IEnumerable<Func<(string, string, MerkleTreeSerialNumberRange[], bool)>> RevokedSerialNumbers()
	{
		const string id = "32473.1";
		yield return static () => ("all", id, [new(0, ulong.MaxValue)], false);
		yield return static () => ("all but the last entry of the last log", id, [new(0, 0xFFFF_FFFF_FFFF_FFFD)], true);

		// A log has at most 2^48-1 entries (Sec. 5.2 of the draft), so none has the index 2^48-1.
		yield return static () => ("all entries of the last log", id, [new(0, 0xFFFF_FFFF_FFFF_FFFE)], false);
		yield return static () => ("all entries, in two ranges", id, [new(0, 0x0001_FFFF_FFFF_FFFE), new(0x0002_0000_0000_0000, 0xFFFF_FFFF_FFFF_FFFE)], false);
		yield return static () => ("all but the first entry of log 2", id, [new(0, 0x0001_FFFF_FFFF_FFFE), new(0x0002_0000_0000_0001, ulong.MaxValue)], true);
		yield return static () => ("all but the first entry of log 3, in three ranges", id, [new(0, 0x0001_FFFF_FFFF_FFFE), new(0x0002_0000_0000_0000, 0x0002_FFFF_FFFF_FFFF), new(0x0003_0000_0000_0001, ulong.MaxValue)], true);

		// An ID of 30 bytes leaves two for 0 and the number of a log, one of which holds a number up to 127.
		string longId = string.Join('.', Enumerable.Repeat("1", 30));
		yield return () => ("all of the logs up to 126", longId, [new(0, 0x007E_FFFF_FFFF_FFFF)], true);
		yield return () => ("all entries of the logs up to 127", longId, [new(0, 0x007F_FFFF_FFFF_FFFE)], false);
	}

	// A peer that chose a certificate of the CA would have none that is valid if all of them are revoked.
	[Test]
	[MethodDataSource(nameof(RevokedSerialNumbers))]
	public async Task NamesAMerkleTreeCAThatHasSerialNumbersLeft(string revokes, string id, MerkleTreeSerialNumberRange[] revoked, bool isNamed)
	{
		MerkleTreeAuthority authority = new(TrustAnchorId.Parse(id), AuthorityKey, SignatureAlgorithm.EcdsaSha256, MerkleTreeCosignerPolicy.AuthorityOnly) { RevokedSerialNumbers = revoked };
		using TrustAnchorCertificateValidator validator = new([new TrustAnchor(authority)], SignatureKey.ImportSubjectPublicKeyInfo);

		await Assert.That(validator.GetTrustAnchorIds(Now).Contains(authority.Id)).IsEqualTo(isNamed).Because(revokes);
	}

	internal static async Task AssertIds(IReadOnlyList<TrustAnchorId> ids, params string[] expected)
	{
		await Assert.That(ids.Select(static id => id.ToString())).IsEquivalentTo(expected, CollectionOrdering.Matching);
	}

	private static TrustAnchor CreateAnchor(Authority authority, bool isCertificate, TrustAnchorId? id = null)
	{
		return isCertificate ? new TrustAnchor(authority.Certificate, id) : new TrustAnchor(authority.Name, authority.Certificate.PublicKeyInfo, id);
	}

	private static SubjectPublicKeyInfo CreateKey()
	{
		using EcdsaP256 key = EcdsaP256.GenerateKey();
		return SubjectPublicKeyInfo.Decode(ExportSubjectPublicKeyInfo(key));
	}

	private static MerkleTreeAuthority CreateAuthority(string id = "32473.1", SubjectPublicKeyInfo? key = null, params MerkleTreeCosigner[] cosigners)
	{
		MerkleTreeCosignerPolicy policy = cosigners is [] ? MerkleTreeCosignerPolicy.AuthorityOnly : new MerkleTreeCosignerPolicy(cosigners, 1);
		return new MerkleTreeAuthority(TrustAnchorId.Parse(id), key ?? AuthorityKey, SignatureAlgorithm.EcdsaSha256, policy, "CA");
	}

	private static MerkleTreeCosigner CreateCosigner(string id = "32473.2", SubjectPublicKeyInfo? key = null, string operatorName = "Mirror", SignatureAlgorithm algorithm = SignatureAlgorithm.EcdsaSha256)
	{
		return new MerkleTreeCosigner(TrustAnchorId.Parse(id), key ?? CosignerKey, algorithm, operatorName);
	}

	// A certificate of the CA with a key, which nothing signed (Sec. 5.5 of the draft).
	private static Certificate CreateCertificate(SubjectPublicKeyInfo key, params CertificateExtension[] more)
	{
		byte[] keyInfo = key.Encoded.ToArray();
		return Sign(new Template { Subject = AuthorityName, SubjectPublicKeyInfo = keyInfo, Extensions = [.. CaExtensions(keyInfo), .. more] }, AuthorityName, Sequence(Oid("1.3.6.1.5.5.7.6.36")), static _ => []);
	}
}
