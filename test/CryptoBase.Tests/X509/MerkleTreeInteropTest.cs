using CryptoBase.Abstractions.Signatures;
using CryptoBase.Signatures;
using CryptoBase.Signatures.Ecdsa;
using CryptoBase.X509;
using System.Buffers.Binary;
using System.Text.Json;
using static CryptoBase.Tests.TestUtils;
using static CryptoBase.Tests.X509.TestPki;
using static CryptoBase.Tests.X509.TrustAnchorCertificateValidatorTest;
using static CryptoBase.Tests.X509.X509TestUtils;

namespace CryptoBase.Tests.X509;

// Certificates, a checkpoint and proofs that other software made under draft-ietf-plants-merkle-tree-certs-09: the demo of the IETF PLANTS WG, github.com/ietf-plants-wg/merkle-tree-certs, tag draft-ietf-plants-merkle-tree-certs-09 (commit f99228887d21c084b004465ef4c6cabbf6c4b968).
// Its CA, 32473.1, has a log, number 1, of 2122 entries, with landmarks at 34, 2036 and 2122 entries. X509/MerkleTree has these files of the demo, or lines of them, as they are:
// mtc-authority.pem is ca_cert.pem, the certificate of the CA, and mtc-cert-INDEX-N.pem is cert_INDEX_N.pem, a certificate of the entry INDEX, here standalone if N is 0 and landmark-relative otherwise.
// mtc-checkpoint.txt is the checkpoint of the log, without six of its eight signatures.
// mtc-consistency.json has the subtrees of the landmarks with their hashes, and what the function SubtreeConsistencyProof of the demo returns for each of them in the tree of the checkpoint.
public class MerkleTreeInteropTest
{
	private const string Standalone = "mtc-cert-2121-0.pem";
	private const string LandmarkRelative = "mtc-cert-2121-1.pem";
	private const string SubordinateAuthority = "mtc-cert-2034-1.pem";

	// The certificates are valid from 2020 to 2030.
	private static readonly DateTimeOffset Time = new(2027, 1, 1, 0, 0, 0, TimeSpan.Zero);

	private static readonly Certificate AuthorityCertificate = ReadCertificate("mtc-authority.pem");

	// 32473.2.1 is a cosigner of the demo, with its key there, and 32473.9 has a key that signed nothing.
	private static readonly MerkleTreeCosigner[] Cosigners =
	[
		new(TrustAnchorId.Parse("32473.2.1"), SubjectPublicKeyInfo.Decode(Convert.FromBase64String("MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEepynk7vjNjsS+xwox/4tPpZyMezhNG9w511lbnvuUwVQ6vGhuiqhavsaa1eZZekLTyW/k0wafir9SEaQ8TKcbQ==")), SignatureAlgorithm.EcdsaSha256, "The operator of the mirror"),
		new(TrustAnchorId.Parse("32473.9"), ReadCertificate(LandmarkRelative).PublicKeyInfo, SignatureAlgorithm.EcdsaSha256, "Another operator")
	];

	// The certificate and the checkpoint have the signatures of the CA (ML-DSA-44) and of 32473.2.1 (ECDSA), those of the checkpoint with a timestamp.
	[Test]
	[Arguments(0, "", true)]
	[Arguments(1, "32473.2.1", true)]
	[Arguments(1, "32473.9", false)]
	[Arguments(2, "32473.2.1 32473.9", false)]
	public async Task AppliesTheCosignerPolicyToCertificatesAndCheckpoints(int requiredOperators, string cosigners, bool accepts)
	{
		Certificate certificate = ReadCertificate(Standalone);
		using TrustAnchorCertificateValidator validator = new([CreateAnchor(requiredOperators, cosigners)], SignatureKey.ImportSubjectPublicKeyInfo);

		using (Assert.Multiple())
		{
			await AssertResult(await Validate(validator, "e.example", certificate), accepts ? [] : [CertificateValidationError.InvalidSignature], certificate, AuthorityCertificate);
			await Assert.That(validator.TryUpdateLandmarks(CreateUpdate(), Time, out string? problem)).IsEqualTo(accepts).Because($"{problem}");
		}
	}

	// Entry 10 is proven in [0, 32), the second time with the signatures of two cosigners that no one knows, as GREASE, entry 32, which has no extensions, in [32, 34), entry 2034 in [1024, 2036), and entry 2121 in [2048, 2122).
	// The ID of the validator selects a certificate, by the properties that the demo gave it, if and only if the validator accepts it.
	[Test]
	[Arguments(Standalone, "e.example", true)]
	[Arguments("mtc-cert-10-12.pem", "b.example", false)]
	[Arguments("mtc-cert-10-13.pem", "b.example", false)]
	[Arguments("mtc-cert-32-1.pem", null, false)]
	[Arguments(SubordinateAuthority, "e.example", false)]
	[Arguments(LandmarkRelative, "e.example", false)]
	public async Task AcceptsALandmarkRelativeCertificateOnceItsLandmarkIsKnown(string file, string? hostName, bool isStandalone)
	{
		Certificate certificate = ReadCertificate(file);
		using TrustAnchorCertificateValidator validator = new([CreateAnchor(1, "32473.2.1")], SignatureKey.ImportSubjectPublicKeyInfo);

		using (Assert.Multiple())
		{
			await AssertState("32473.1", isStandalone);
			await UpdateLandmarks(validator);
			await AssertState("32473.1.2.1.3", true);
		}

		async Task AssertState(string expectedId, bool accepts)
		{
			TrustAnchorId id = validator.GetTrustAnchorIds(Time).Single();
			await Assert.That(id.ToString()).IsEqualTo(expectedId);
			await Assert.That(IsSelected(file, id)).IsEqualTo(accepts);
			await AssertResult(await Validate(validator, hostName, certificate), accepts ? [] : [CertificateValidationError.InvalidSignature], certificate, AuthorityCertificate);
		}
	}

	// Sec. 7.5. The policy of the demo revokes the entries from 2100 on.
	[Test]
	[Arguments(Standalone, "e.example", true)]
	[Arguments(LandmarkRelative, "e.example", true)]
	[Arguments("mtc-cert-10-12.pem", "b.example", false)]
	public async Task RefusesARevokedSerialNumber(string file, string hostName, bool isRevoked)
	{
		Certificate certificate = ReadCertificate(file);
		using TrustAnchorCertificateValidator validator = new([CreateAnchor(revoked: MerkleTreeSerialNumberRange.FromLog(1, 2100))], SignatureKey.ImportSubjectPublicKeyInfo);
		await UpdateLandmarks(validator);

		await AssertResult(await Validate(validator, hostName, certificate), isRevoked ? [CertificateValidationError.Revoked] : [], certificate, AuthorityCertificate);
	}

	// Sec. 12.9: what a subordinate CA issues is in no log, where other operators would see it.
	// The private key of this one is not at hand, so the validator gets another key in its place when it imports that of the certificate.
	[Test]
	[Arguments(0, "", true)]
	[Arguments(1, "32473.2.1", false)]
	public async Task RefusesASubordinateAuthorityIfOtherOperatorsAreRequired(int requiredOperators, string cosigners, bool accepts)
	{
		using EcdsaP256 key = EcdsaP256.GenerateKey();
		byte[] publicKey = ExportSubjectPublicKeyInfo(key);
		Certificate subordinate = ReadCertificate(SubordinateAuthority);
		Certificate leaf = Sign(LeafTemplate() with { NotBefore = Time, NotAfter = Time }, subordinate.Subject.ToArray(), key, SignatureAlgorithm.EcdsaSha256);
		using TrustAnchorCertificateValidator validator = new([CreateAnchor(requiredOperators, cosigners)], info => SignatureKey.ImportSubjectPublicKeyInfo(info.SequenceEqual(subordinate.PublicKeyInfo.Encoded.Span) ? publicKey : info));
		await UpdateLandmarks(validator);

		await AssertResult(await Validate(validator, null, leaf, subordinate), accepts ? [] : [CertificateValidationError.NotValidForUsage], leaf, subordinate, AuthorityCertificate);
	}

	// Every bit of the certificate without signatures counts, and so does every bit of the other one, of which every 13th is tried, up to its last 4635 bytes: the signature of 32473.2.3, which the policy does not know.
	[Test]
	[Arguments(LandmarkRelative, 0, 1)]
	[Arguments(Standalone, 4635, 13)]
	public async Task RefusesACertificateWithAChangedBit(string file, int ignoredBytes, int step)
	{
		Certificate certificate = ReadCertificate(file);
		using TrustAnchorCertificateValidator validator = new([CreateAnchor(1, "32473.2.1")], SignatureKey.ImportSubjectPublicKeyInfo);
		await UpdateLandmarks(validator);
		await AssertValid(await Validate(validator, null, certificate), certificate, AuthorityCertificate);
		List<int> accepted = [];

		for (int i = 0; i < (certificate.Encoded.Length - ignoredBytes) * 8; i += step)
		{
			byte[] encoded = certificate.Encoded.ToArray();
			encoded[i / 8] ^= (byte)(1 << i % 8);
			Certificate changed;

			try
			{
				changed = Certificate.Decode(encoded);
			}
			catch (ArgumentException)
			{
				continue;
			}

			if ((await Validate(validator, null, changed)).IsValid)
			{
				accepted.Add(i);
			}
		}

		await Assert.That(accepted).IsEmpty();
	}

	private static async Task AssertResult(CertificateValidationResult result, CertificateValidationError[] errors, params Certificate[] path)
	{
		await (errors is [] ? AssertValid(result, path) : AssertInvalid(result, errors, CertificatePathEnd.TrustAnchor, path));
	}

	private static ValueTask<CertificateValidationResult> Validate(TrustAnchorCertificateValidator validator, string? hostName, params Certificate[] presented)
	{
		return validator.ValidateAsync(new CertificateValidationContext(presented, CertificateUsage.ServerAuthentication) { HostName = hostName, TimeProvider = new FixedTimeProvider(Time) });
	}

	private static async Task UpdateLandmarks(TrustAnchorCertificateValidator validator)
	{
		await Assert.That(validator.TryUpdateLandmarks(CreateUpdate(), Time, out string? problem)).IsTrue().Because($"{problem}");
	}

	// Whether a server that has the certificate of the file selects it for the ID, by the CertificatePropertyList in the file (draft-ietf-tls-trust-anchor-ids-08, Secs. 5.3 and 7).
	private static bool IsSelected(string file, TrustAnchorId id)
	{
		// The length of the list, trust_anchor_id with its length, and trust_anchor_groups with its length, that of its list, and that of the only pattern there.
		ReadOnlySpan<byte> properties = PemBlock(ReadResource(file), "CERTIFICATE PROPERTIES");
		int idLength = properties[5];
		return id.Equals(TrustAnchorId.Decode(properties.Slice(6, idLength))) || TrustAnchorIdPattern.Decode(properties.Slice(idLength + 13, properties[idLength + 12])).Contains(id);
	}

	// The CA with the cosigners whose IDs are given, separated by spaces.
	private static TrustAnchor CreateAnchor(int requiredOperators = 0, string cosigners = "", params MerkleTreeSerialNumberRange[] revoked)
	{
		MerkleTreeCosignerPolicy policy = requiredOperators is 0 ? MerkleTreeCosignerPolicy.AuthorityOnly : new MerkleTreeCosignerPolicy(Cosigners.Where(cosigner => cosigners.Split(' ').Contains($"{cosigner.Id}")), requiredOperators);
		return new TrustAnchor(new MerkleTreeAuthority(AuthorityCertificate, policy, "The operator of the CA") { RevokedSerialNumbers = revoked });
	}

	private static MerkleTreeLandmarkUpdate CreateUpdate()
	{
		// The demo has no expirations of landmarks. The first that Sec. 6.4.1 allows is the end of the validity of the certificates.
		DateTimeOffset expiration = AuthorityCertificate.NotAfter;
		MerkleTreeLandmark[] landmarks = [new(0, 0, DateTimeOffset.UnixEpoch), new(1, 34, expiration), new(2, 2036, expiration), new(3, 2122, expiration)];

		// A signed note: the name of the log, the size of its tree, the hash of the root, an empty line, and a line for each signature.
		string[] note = ReadResource("mtc-checkpoint.txt").Split('\n');
		MerkleTreeCheckpoint checkpoint = new(ulong.Parse(note[1]), Convert.FromBase64String(note[2]));

		using Stream stream = OpenResource("mtc-consistency.json");
		using JsonDocument proofs = JsonDocument.Parse(stream);
		IEnumerable<MerkleTreeSubtree> subtrees = proofs.RootElement.EnumerateArray().Select(static subtree => new MerkleTreeSubtree(subtree.GetProperty("start").GetUInt64(), subtree.GetProperty("end").GetUInt64(), subtree.GetProperty("hash").GetBytesFromBase64(), subtree.GetProperty("proof").GetBytesFromBase64()));

		return new MerkleTreeLandmarkUpdate(TrustAnchorId.Parse("32473.1"), 1, landmarks, checkpoint, note[4..^1].Select(ReadSignature), subtrees);

		// A dash, the name of the cosigner, and in base64 an ID of its key in 4 bytes, the timestamp in 8 bytes, and the signature.
		static MerkleTreeCheckpointSignature ReadSignature(string line)
		{
			string[] fields = line.Split(' ');
			ReadOnlySpan<byte> value = Convert.FromBase64String(fields[2]);
			return new MerkleTreeCheckpointSignature(TrustAnchorId.Parse(fields[1].AsSpan("oid/1.3.6.1.4.1.".Length)), BinaryPrimitives.ReadUInt64BigEndian(value.Slice(4)), value.Slice(12));
		}
	}
}
