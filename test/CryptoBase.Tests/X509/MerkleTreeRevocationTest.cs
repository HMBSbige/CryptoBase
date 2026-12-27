using CryptoBase.Signatures;
using CryptoBase.Signatures.Ecdsa;
using CryptoBase.X509;
using System.Security.Cryptography.X509Certificates;
using static CryptoBase.Tests.X509.MerkleTreePathTest;
using static CryptoBase.Tests.X509.TestPki;
using static CryptoBase.Tests.X509.TrustAnchorCertificateValidatorTest;
using static CryptoBase.Tests.X509.TrustAnchorRetrievalTest;
using static CryptoBase.Tests.X509.X509TestUtils;

namespace CryptoBase.Tests.X509;

// What revokes a certificate of a Merkle Tree CA (draft-ietf-plants-merkle-tree-certs-09) for TrustAnchorCertificateValidator: the ranges of serial numbers of the trust anchor (Sec. 7.5), and the CRLs and OCSP responses that the CA signs with its key (Sec. 5.4).
internal sealed class MerkleTreeRevocationTest
{
	// Each revokes entry 5 of log 1 and leaves the other one.
	public static IEnumerable<Func<(string Case, Func<TestMerkleTreeAuthority, MerkleTreeAuthority> Trust, int Other)>> RevokedRanges()
	{
		yield return static () => ("a range that the caller gives", static ca => new MerkleTreeAuthority(ca.Id, ca.PublicKeyInfo, ca.Algorithm, MerkleTreeCosignerPolicy.AuthorityOnly) { RevokedSerialNumbers = [MerkleTreeSerialNumberRange.FromLog(1, 5, 5)] }, 4);
		yield return static () => ("what is below the least serial number of the CA", static ca => ca.Trust(ca.CreateCertificate(minSerial: 0x0001_0000_0000_0006)), 6);
		yield return static () => ("what is above the greatest serial number of the CA", static ca => ca.Trust(ca.CreateCertificate(maxSerial: 0x0001_0000_0000_0004)), 4);
		yield return static () => ("all but the one serial number of the CA", static ca => ca.Trust(ca.CreateCertificate(0x0001_0000_0000_0004, 0x0001_0000_0000_0004)), 4);
	}

	// The ranges hold whatever else keeps a validator from finding a certificate revoked: the default mode, which checks nothing, IgnoreRevocationUnknown, noRevAvail in the certificate (RFC 9608), or a subtree that is trusted without signatures.
	[Test]
	[MethodDataSource(nameof(RevokedRanges))]
	public async Task RefusesASerialNumberInARevokedRange(string @case, Func<TestMerkleTreeAuthority, MerkleTreeAuthority> trust, int other)
	{
		using TestMerkleTreeAuthority ca = new();
		TestMerkleTreeLog log = new(ca, size: 5);
		log.Add(LeafTemplate(NullExtension(NoRevAvailOid)));
		log.Grow(8);
		MerkleTreeAuthority authority = trust(ca);
		Certificate[] end = authority.Certificate is { } certificate ? [certificate] : [];
		using TrustAnchorCertificateValidator validator = new([new TrustAnchor(authority)], SignatureKey.ImportSubjectPublicKeyInfo) { IgnoreRevocationUnknown = true };

		using (Assert.Multiple())
		{
			await Assert.That(validator.TryUpdateLandmarks(log.CreateUpdate([new(0, 0, DateTimeOffset.UnixEpoch), new(1, 4, Now.AddDays(10)), new(2, 8, Now.AddDays(20))], 8, ca), Now, out _)).IsTrue();

			foreach (Func<int, Certificate> issue in (Func<int, Certificate>[])[index => log.Issue(index, 4, 8, ca), index => log.Issue(index, index & ~1, (index & ~1) + 2)])
			{
				Certificate revoked = issue(5);
				Certificate valid = issue(other);

				await AssertInvalid(await Validate(validator, [revoked]), [CertificateValidationError.Revoked], CertificatePathEnd.TrustAnchor, @case, [revoked, .. end]);
				await AssertValid(await Validate(validator, [valid]), [valid, .. end]);
			}
		}
	}

	// The bounds on serial numbers are independent: if the lower one exceeds the upper one, all serial numbers are revoked (Secs. 5.5 and 7.1 of the draft).
	[Test]
	public async Task AcceptsNothingOfACAThatMayUseNoSerialNumber()
	{
		using TestMerkleTreeAuthority ca = new();
		TestMerkleTreeLog log = new(ca, size: 8);
		Certificate certificate = ca.CreateCertificate(0x0001_0000_0000_0006, 0x0001_0000_0000_0005);
		using TrustAnchorCertificateValidator validator = new([new TrustAnchor(ca.Trust(certificate))], SignatureKey.ImportSubjectPublicKeyInfo);

		using (Assert.Multiple())
		{
			foreach (int index in (int[])[5, 6])
			{
				Certificate leaf = log.Issue(index, 4, 8, ca);
				await AssertInvalid(await Validate(validator, [leaf]), [CertificateValidationError.Revoked], CertificatePathEnd.TrustAnchor, leaf, certificate);
			}

			await Assert.That(validator.TryUpdateLandmarks(log.CreateUpdate([new(0, 0, DateTimeOffset.UnixEpoch), new(1, 8, Now.AddDays(10))], 8, ca), Now, out string? problem)).IsFalse();
			await Assert.That(problem).IsEqualTo("Every serial number of log 1 of the CA 32473.1 is revoked.");
			await Assert.That(validator.GetTrustAnchorIds(Now)).IsEmpty();
		}
	}

	// The key of the CA signs its CRLs as that of any CA does: its certificate, if the caller has one, must allow it (RFC 5280, Sec. 6.3.3 (f)), and otherwise the status of what it issued is unknown.
	[Test]
	[Arguments(null, true, CertificateValidationError.Revoked)]
	[Arguments(null, false, null)]
	[Arguments(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true, CertificateValidationError.Revoked)]
	[Arguments(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, false, null)]
	[Arguments(X509KeyUsageFlags.KeyCertSign, true, CertificateValidationError.RevocationUnknown)]
	[Arguments(X509KeyUsageFlags.KeyCertSign, false, CertificateValidationError.RevocationUnknown)]
	public async Task TakesACrlThatTheKeyOfTheCASigned(X509KeyUsageFlags? keyUsage, bool isListed, CertificateValidationError? error)
	{
		using TestMerkleTreeAuthority ca = new();
		Certificate? certificate = keyUsage is { } flags ? WithKeyUsage(ca, flags) : null;
		Certificate leaf = ca.Issue(LeafTemplate());
		Certificate[] path = certificate is null ? [leaf] : [leaf, certificate];
		using TrustAnchorCertificateValidator validator = new([new TrustAnchor(certificate is null ? ca.Trust() : ca.Trust(certificate))], SignatureKey.ImportSubjectPublicKeyInfo)
		{
			RevocationMode = X509RevocationMode.Offline,
			RevocationLists = [DecodeCrl(ca.ToSigner(), isListed ? [leaf] : [])]
		};

		CertificateValidationResult result = await Validate(validator, [leaf]);

		if (error is { } expected)
		{
			await AssertInvalid(result, [expected], CertificatePathEnd.TrustAnchor, path);
		}
		else
		{
			await AssertValid(result, path);
		}
	}

	// The key of the CA signs an OCSP response too, which asks nothing of the key usage of the CA.
	// It signs no certificate of a delegated responder (RFC 6960, Sec. 4.2.2.2), and one in a log of the CA makes no responder either.
	[Test]
	[MatrixDataSource]
	public async Task TakesAnOcspResponseThatTheKeyOfTheCASignedItself([Matrix(false, true)] bool isStapled, [Matrix(false, true)] bool hasCertificate)
	{
		using TestMerkleTreeAuthority ca = new();
		using EcdsaP256 responderKey = EcdsaP256.GenerateKey();
		Authority signer = ca.ToSigner();
		Template responder = TestOcsp.ResponderTemplate(responderKey);
		Certificate certificate = WithKeyUsage(ca, X509KeyUsageFlags.KeyCertSign);
		MerkleTreeAuthority authority = hasCertificate ? ca.Trust(certificate) : ca.Trust();
		Certificate leaf = ca.Issue(LeafTemplate(Aia(ocsp: [OcspUri])));
		Certificate[] path = hasCertificate ? [leaf, certificate] : [leaf];
		byte[] certificateId = TestOcsp.Sha256CertificateIdOf(leaf, certificate);

		using (Assert.Multiple())
		{
			await AssertValid(await Check(Ocsp(leaf, signer, TestOcsp.Good, certificateId: certificateId)), path);
			await AssertInvalid(await Check(Ocsp(leaf, signer, TestOcsp.Revoked(Now.AddHours(-1)), certificateId: certificateId)), [CertificateValidationError.Revoked], CertificatePathEnd.TrustAnchor, path);

			foreach (Certificate delegated in (Certificate[])[signer.Issue(responder), ca.Issue(responder)])
			{
				CertificateValidationResult result = await Check(TestOcsp.DelegatedResponse(certificateId, delegated).Encode(responderKey));
				await AssertInvalid(result, [isStapled ? CertificateValidationError.InvalidOcspResponse : CertificateValidationError.RevocationUnknown], CertificatePathEnd.TrustAnchor, path);
				await Assert.That(result.Message).Contains("a Merkle Tree CA, whose key signs no certificate of a delegated responder");
			}
		}

		async Task<CertificateValidationResult> Check(byte[] response)
		{
			using TrustAnchorCertificateValidator validator = new([new TrustAnchor(authority)], SignatureKey.ImportSubjectPublicKeyInfo)
			{
				RevocationMode = X509RevocationMode.Online,
				Retriever = new FakeRetriever { Responder = isStapled ? null : response }
			};

			return await Validate(validator, [leaf], stapledOcspResponse: isStapled ? response : null);
		}
	}

	// Without a validator, FindResponder takes the certificate of any CA, also one whose extension does not decode, which is that of a Merkle Tree CA all the same.
	[Test]
	[Arguments(true)]
	[Arguments(false)]
	public async Task FindsNoDelegatedResponderOfAMerkleTreeCA(bool isValid)
	{
		using Authority ca = Authority.CreateRoot(more: [AuthorityExtension(isValid: isValid)]);
		using EcdsaP256 responderKey = EcdsaP256.GenerateKey();
		byte[] certificateId = TestOcsp.CertificateIdOf(ca.IssueLeaf(), ca.Certificate);
		OcspResponse.Basic own = new TestOcsp.Basic { ResponderId = TestOcsp.ResponderByName(ca.Name), Responses = [new TestOcsp.SingleEntry { CertificateId = certificateId }.Encode()] }.Decode(ca.Key);
		OcspResponse.Basic delegated = TestOcsp.DelegatedResponse(certificateId, ca.Issue(TestOcsp.ResponderTemplate(responderKey))).Decode(responderKey);

		using (Assert.Multiple())
		{
			await Assert.That(own.FindResponder(ca.Certificate, SignatureKey.ImportSubjectPublicKeyInfo, out _)).IsSameReferenceAs(ca.Certificate);
			await Assert.That(delegated.FindResponder(ca.Certificate, SignatureKey.ImportSubjectPublicKeyInfo, out string? problem)).IsNull();
			await Assert.That(problem).IsEqualTo("The response's responder is not the certificate's issuer, a Merkle Tree CA, whose key signs no certificate of a delegated responder.");
		}
	}

	// Sec. 5.5 of the draft: a certificate with the extension is that of a Merkle Tree CA, and so of no responder that an ordinary CA certifies.
	[Test]
	[MatrixDataSource]
	public async Task TheCertificateOfAMerkleTreeCAIsThatOfNoDelegatedResponder([Matrix(false, true)] bool critical, [Matrix(false, true)] bool isValid)
	{
		using Authority root = Authority.CreateRoot();
		using EcdsaP256 responderKey = EcdsaP256.GenerateKey();
		Template template = TestOcsp.ResponderTemplate(responderKey);
		Certificate responder = root.Issue(template with { Extensions = [.. template.Extensions, AuthorityExtension(critical, isValid)] });
		Certificate leaf = root.IssueLeaf();
		byte[] response = TestOcsp.DelegatedResponse(TestOcsp.CertificateIdOf(leaf, root.Certificate), responder).Encode(responderKey);
		using TrustAnchorCertificateValidator validator = new([root.Certificate], SignatureKey.ImportSubjectPublicKeyInfo) { RevocationMode = X509RevocationMode.Offline };

		CertificateValidationResult result = await Validate(validator, [leaf], stapledOcspResponse: response);

		using (Assert.Multiple())
		{
			await AssertInvalid(result, [CertificateValidationError.InvalidOcspResponse], CertificatePathEnd.TrustAnchor, leaf, root.Certificate);
			await Assert.That(result.Message).Contains("The responder's certificate is that of a Merkle Tree CA.");
		}
	}

	private static Certificate WithKeyUsage(TestMerkleTreeAuthority ca, X509KeyUsageFlags keyUsage)
	{
		return ca.CreateCertificate(change: template => template with { Extensions = [.. template.Extensions.Select(extension => extension.Oid is CertificateExtension.KeyUsage ? KeyUsage(keyUsage) : extension)] });
	}
}
