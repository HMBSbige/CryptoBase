using CryptoBase.Abstractions;
using CryptoBase.Abstractions.Signatures;
using CryptoBase.Kems.MLKem;
using CryptoBase.KeyAgreements.Xdh;
using CryptoBase.Signatures;
using CryptoBase.X509;
using System.Security.Cryptography.X509Certificates;
using static CryptoBase.Tests.TestUtils;
using static CryptoBase.Tests.X509.TestPki;
using static CryptoBase.Tests.X509.TrustAnchorCertificateValidatorTest;
using static CryptoBase.Tests.X509.X509TestUtils;

namespace CryptoBase.Tests.X509;

// Certificates whose keys encapsulate or agree on keys, ML-KEM (RFC 9935) and X25519 and X448 (RFC 8410), as recipients of CMS messages have them.
[GenerateGenericTest(typeof(MLKem512))]
[GenerateGenericTest(typeof(MLKem768))]
[GenerateGenericTest(typeof(MLKem1024))]
[GenerateGenericTest(typeof(X25519))]
[GenerateGenericTest(typeof(X448))]
public class KeyEstablishmentCertificateTest<T> where T : class, IDerKey<T>
{
	// RFC 9935, Sec. 5 and RFC 8410, Sec. 5.
	private static readonly X509KeyUsageFlags RequiredUsage = typeof(T) == typeof(X25519) || typeof(T) == typeof(X448) ? X509KeyUsageFlags.KeyAgreement : X509KeyUsageFlags.KeyEncipherment;

	// The importer, which imports keys that verify, is not asked for the peer's key; ImportKey lets an InvalidOperationException through.
	[Test]
	public async Task PeerCertificatesValidateWithoutTheImporter()
	{
		using Authority root = Authority.CreateRoot();
		using Authority intermediate = root.CreateIntermediate();
		byte[] subjectPublicKeyInfo = NewSubjectPublicKeyInfo();
		Certificate withKeyUsage = IssueLeaf(intermediate, subjectPublicKeyInfo, KeyUsage(RequiredUsage), ExtendedKeyUsage(EmailProtectionOid));
		Certificate withoutKeyUsage = IssueLeaf(intermediate, subjectPublicKeyInfo);

		using (Assert.Multiple())
		{
			await AssertValid(await Validate([root.Certificate], [withKeyUsage, intermediate.Certificate], CertificateUsage.EmailProtection, importPublicKey: Import), withKeyUsage, intermediate.Certificate, root.Certificate);
			await AssertValid(await Validate([root.Certificate], [withoutKeyUsage, intermediate.Certificate], CertificateUsage.EmailProtection, importPublicKey: Import), withoutKeyUsage, intermediate.Certificate, root.Certificate);
			await AssertValid(await Validate([withKeyUsage], [withKeyUsage], CertificateUsage.EmailProtection, importPublicKey: Import), withKeyUsage);
		}

		ISignatureKey Import(ReadOnlySpan<byte> source)
		{
			return source.SequenceEqual(subjectPublicKeyInfo) ? throw new InvalidOperationException("The importer was asked for the peer's key.") : SignatureKey.ImportSubjectPublicKeyInfo(source);
		}
	}

	// TLS authenticates a peer by its signature, which such a key cannot make.
	[Test]
	public async Task TlsRefusesTheKeys()
	{
		using Authority root = Authority.CreateRoot();
		Certificate leaf = IssueLeaf(root, NewSubjectPublicKeyInfo(), KeyUsage(RequiredUsage));

		using (Assert.Multiple())
		{
			foreach (CertificateUsage usage in (CertificateUsage[])[CertificateUsage.ServerAuthentication, CertificateUsage.ClientAuthentication])
			{
				await AssertInvalid(await Validate([root.Certificate], [leaf], usage), [CertificateValidationError.NotValidForUsage], CertificatePathEnd.TrustAnchor, usage.ToString(), [leaf, root.Certificate]);
			}
		}
	}

	// A key purpose that CertificateUsage does not name takes the keys as S/MIME does, as RFC 5280 keeps no purpose to keys that sign.
	[Test]
	public async Task AnotherKeyPurposeTakesTheKeys()
	{
		using Authority root = Authority.CreateRoot();
		byte[] subjectPublicKeyInfo = NewSubjectPublicKeyInfo();
		Certificate leaf = IssueLeaf(root, subjectPublicKeyInfo, KeyUsage(RequiredUsage));
		Certificate withWrongKeyUsage = IssueLeaf(root, subjectPublicKeyInfo, KeyUsage(X509KeyUsageFlags.DigitalSignature));
		using TrustAnchorCertificateValidator validator = new([root.Certificate], SignatureKey.ImportSubjectPublicKeyInfo);

		using (Assert.Multiple())
		{
			await AssertValid(await validator.ValidateAsync(new CertificateValidationContext([leaf], CodeSigningOid)), leaf, root.Certificate);
			await AssertInvalid(await validator.ValidateAsync(new CertificateValidationContext([withWrongKeyUsage], CodeSigningOid)), [CertificateValidationError.NotValidForUsage], CertificatePathEnd.TrustAnchor, withWrongKeyUsage, root.Certificate);
		}
	}

	// RFC 9935, Sec. 5: keyEncipherment alone; RFC 8410, Sec. 5: keyAgreement, with encipherOnly or decipherOnly at most.
	[Test]
	public async Task KeyUsageMustSuitTheKey()
	{
		using Authority root = Authority.CreateRoot();
		byte[] subjectPublicKeyInfo = NewSubjectPublicKeyInfo();
		X509KeyUsageFlags[] valid = RequiredUsage is X509KeyUsageFlags.KeyAgreement
			? [X509KeyUsageFlags.KeyAgreement, X509KeyUsageFlags.KeyAgreement | X509KeyUsageFlags.EncipherOnly, X509KeyUsageFlags.KeyAgreement | X509KeyUsageFlags.DecipherOnly]
			: [X509KeyUsageFlags.KeyEncipherment];
		X509KeyUsageFlags[] invalid = RequiredUsage is X509KeyUsageFlags.KeyAgreement
			? [X509KeyUsageFlags.KeyEncipherment, X509KeyUsageFlags.DigitalSignature, X509KeyUsageFlags.KeyAgreement | X509KeyUsageFlags.DigitalSignature, X509KeyUsageFlags.KeyAgreement | X509KeyUsageFlags.EncipherOnly | X509KeyUsageFlags.DecipherOnly, X509KeyUsageFlags.EncipherOnly]
			: [X509KeyUsageFlags.KeyAgreement, X509KeyUsageFlags.DigitalSignature, X509KeyUsageFlags.KeyEncipherment | X509KeyUsageFlags.DataEncipherment, X509KeyUsageFlags.KeyEncipherment | X509KeyUsageFlags.KeyAgreement, X509KeyUsageFlags.KeyEncipherment | X509KeyUsageFlags.DecipherOnly, X509KeyUsageFlags.KeyEncipherment | X509KeyUsageFlags.EncipherOnly];

		using (Assert.Multiple())
		{
			foreach (X509KeyUsageFlags flags in valid)
			{
				Certificate leaf = IssueLeaf(root, subjectPublicKeyInfo, KeyUsage(flags));
				await AssertValid(await Validate([root.Certificate], [leaf], CertificateUsage.EmailProtection), leaf, root.Certificate);
			}

			foreach (X509KeyUsageFlags flags in invalid)
			{
				Certificate leaf = IssueLeaf(root, subjectPublicKeyInfo, KeyUsage(flags));
				await AssertInvalid(await Validate([root.Certificate], [leaf], CertificateUsage.EmailProtection), [CertificateValidationError.NotValidForUsage], CertificatePathEnd.TrustAnchor, flags.ToString(), [leaf, root.Certificate]);
			}
		}
	}

	// For any usage, so that a usage that refuses the key does not hide that it is malformed.
	[Test]
	public async Task KeysOfAnotherLengthAreMalformed()
	{
		using Authority root = Authority.CreateRoot();
		SubjectPublicKeyInfo info = SubjectPublicKeyInfo.Decode(NewSubjectPublicKeyInfo());
		byte[] algorithmIdentifier = info.Algorithm.Encoded.ToArray();
		int length = info.PublicKey.Length;

		using (Assert.Multiple())
		{
			foreach (int other in (int[])[length - 1, length + 1, 0])
			{
				Certificate leaf = IssueLeaf(root, Sequence(algorithmIdentifier, Tlv(0x03, new byte[other + 1])), KeyUsage(RequiredUsage));
				await AssertInvalid(await Validate([root.Certificate], [leaf], CertificateUsage.EmailProtection), [CertificateValidationError.Malformed], CertificatePathEnd.TrustAnchor, $"{other} bytes", [leaf, root.Certificate]);
				await AssertInvalid(await Validate([root.Certificate], [leaf]), [CertificateValidationError.Malformed, CertificateValidationError.NotValidForUsage], CertificatePathEnd.TrustAnchor, $"{other} bytes for TLS", [leaf, root.Certificate]);
			}
		}
	}

	// A key that cannot sign cannot be a CA's, the trust anchor's included, even with keyCertSign and the key usage that the key needs, so such a trust anchor is not named either.
	[Test]
	public async Task CasCannotHoldTheKeys()
	{
		using Authority root = Authority.CreateRoot();
		byte[] subjectPublicKeyInfo = NewSubjectPublicKeyInfo();
		byte[] intermediateName = Name("CN=Intermediate");
		byte[] keyIdentifier = KeyIdentifierOf(subjectPublicKeyInfo);
		Template ca = new()
		{
			Subject = intermediateName,
			SubjectPublicKeyInfo = subjectPublicKeyInfo,
			Extensions = [BasicConstraints(true), KeyUsage(RequiredUsage | X509KeyUsageFlags.KeyCertSign), SubjectKeyIdentifier(keyIdentifier)]
		};
		Certificate intermediate = root.Issue(ca with { Extensions = [.. ca.Extensions, AuthorityKeyIdentifier(root.KeyIdentifier)] });
		Certificate anchor = Sign(ca, intermediateName, root.Key, root.Algorithm);
		using TrustAnchorCertificateValidator anchors = new([anchor, root.Certificate], SignatureKey.ImportSubjectPublicKeyInfo);

		// Another key signs the leaf in the name of the intermediate, as no signature of its key could exist.
		Certificate leaf = Sign(new Template { Subject = Name("CN=Leaf"), SubjectPublicKeyInfo = ExportSubjectPublicKeyInfo(root.Key), Extensions = [AuthorityKeyIdentifier(keyIdentifier)] }, intermediateName, root.Key, root.Algorithm);

		using (Assert.Multiple())
		{
			await AssertInvalid(await Validate([root.Certificate], [leaf, intermediate]), [CertificateValidationError.NotValidForUsage], CertificatePathEnd.TrustAnchor, leaf, intermediate, root.Certificate);
			await AssertInvalid(await Validate([anchor], [leaf]), [CertificateValidationError.NotValidForUsage], CertificatePathEnd.TrustAnchor, leaf, anchor);

			// IssuerKeyAlgorithms, which cannot have such a type, adds no error of its own.
			await AssertInvalid(await Validate([root.Certificate], [leaf, intermediate], algorithmPolicy: new CertificateAlgorithmPolicy { IssuerKeyAlgorithms = [PublicKeyAlgorithm.EcP256] }), [CertificateValidationError.NotValidForUsage], CertificatePathEnd.TrustAnchor, leaf, intermediate, root.Certificate);
			ReadOnlyMemory<byte> subject = await Assert.That(anchors.TrustAnchorSubjects).HasSingleItem();
			await Assert.That(subject).IsEquivalentTo(root.Certificate.Subject.ToArray(), CollectionOrdering.Matching);
		}
	}

	private static Certificate IssueLeaf(Authority issuer, byte[] subjectPublicKeyInfo, params CertificateExtension[] extensions)
	{
		return issuer.Issue(new Template { Subject = Name("CN=Recipient"), SubjectPublicKeyInfo = subjectPublicKeyInfo, Extensions = [.. extensions, AuthorityKeyIdentifier(issuer.KeyIdentifier)] });
	}

	private static byte[] NewSubjectPublicKeyInfo()
	{
		using T key = DerKeyTestUtils.CreateKey<T>();
		return ExportSubjectPublicKeyInfo(key);
	}
}
