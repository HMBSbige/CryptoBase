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
public class KeyEstablishmentCertificateTest
{
	// Each algorithm with the key usage that it needs (RFC 9935, Sec. 5; RFC 8410, Sec. 5).
	public static IEnumerable<(PublicKeyAlgorithm Algorithm, X509KeyUsageFlags KeyUsage)> Algorithms()
	{
		yield return (PublicKeyAlgorithm.MLKem512, X509KeyUsageFlags.KeyEncipherment);
		yield return (PublicKeyAlgorithm.MLKem768, X509KeyUsageFlags.KeyEncipherment);
		yield return (PublicKeyAlgorithm.MLKem1024, X509KeyUsageFlags.KeyEncipherment);
		yield return (PublicKeyAlgorithm.X25519, X509KeyUsageFlags.KeyAgreement);
		yield return (PublicKeyAlgorithm.X448, X509KeyUsageFlags.KeyAgreement);
	}

	// The importer, which imports keys that verify, is not asked for the peer's key; ImportKey lets an InvalidOperationException through.
	[Test]
	[MethodDataSource(nameof(Algorithms))]
	public async Task PeerCertificatesValidateWithoutTheImporter(PublicKeyAlgorithm algorithm, X509KeyUsageFlags keyUsage)
	{
		using Authority root = Authority.CreateRoot();
		using Authority intermediate = root.CreateIntermediate();
		byte[] subjectPublicKeyInfo = NewSubjectPublicKeyInfo(algorithm);
		Certificate withKeyUsage = IssueLeaf(intermediate, subjectPublicKeyInfo, KeyUsage(keyUsage), ExtendedKeyUsage(EmailProtectionOid));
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
	[MethodDataSource(nameof(Algorithms))]
	public async Task TlsRefusesTheKeys(PublicKeyAlgorithm algorithm, X509KeyUsageFlags keyUsage)
	{
		using Authority root = Authority.CreateRoot();
		Certificate leaf = IssueLeaf(root, NewSubjectPublicKeyInfo(algorithm), KeyUsage(keyUsage));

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
	[MethodDataSource(nameof(Algorithms))]
	public async Task AnotherKeyPurposeTakesTheKeys(PublicKeyAlgorithm algorithm, X509KeyUsageFlags keyUsage)
	{
		using Authority root = Authority.CreateRoot();
		Certificate leaf = IssueLeaf(root, NewSubjectPublicKeyInfo(algorithm), KeyUsage(keyUsage));
		Certificate withWrongKeyUsage = IssueLeaf(root, NewSubjectPublicKeyInfo(algorithm), KeyUsage(X509KeyUsageFlags.DigitalSignature));
		using TrustAnchorCertificateValidator validator = new([root.Certificate], SignatureKey.ImportSubjectPublicKeyInfo);

		using (Assert.Multiple())
		{
			await AssertValid(await validator.ValidateAsync(new CertificateValidationContext([leaf], CodeSigningOid)), leaf, root.Certificate);
			await AssertInvalid(await validator.ValidateAsync(new CertificateValidationContext([withWrongKeyUsage], CodeSigningOid)), [CertificateValidationError.NotValidForUsage], CertificatePathEnd.TrustAnchor, withWrongKeyUsage, root.Certificate);
		}
	}

	// RFC 9935, Appendix C.3: the certificate for each public key of Appendix C.2, which the ML-DSA key of RFC 9881 of the same security category issues, with a critical key usage extension that asserts keyEncipherment.
	// OpenSSL 3.5.9 verifies each against its issuer for S/MIME encryption.
	[Test]
	[Arguments(512)]
	[Arguments(768)]
	[Arguments(1024)]
	public async Task Rfc9935CertificatesValidateForEmailProtection(int parameterSet)
	{
		Certificate certificate = ReadCertificate($"rfc9935-mlkem{parameterSet}-certificate.pem");
		byte[] subjectPublicKeyInfo = PemBlock(ReadResource($"rfc9935-mlkem{parameterSet}.pem"), "PUBLIC KEY");
		(PublicKeyAlgorithm algorithm, string issuer) = parameterSet switch
		{
			512 => (PublicKeyAlgorithm.MLKem512, "rfc9881-mldsa44.pem"),
			768 => (PublicKeyAlgorithm.MLKem768, "rfc9881-mldsa65.pem"),
			_ => (PublicKeyAlgorithm.MLKem1024, "rfc9881-mldsa87.pem")
		};
		Certificate anchor = ReadCertificate(issuer);

		using IDerKey key = parameterSet switch
		{
			512 => MLKem512.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo),
			768 => MLKem768.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo),
			_ => MLKem1024.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo)
		};

		using (Assert.Multiple())
		{
			await Assert.That(certificate.PublicKeyInfo.KeyAlgorithm).IsEqualTo(algorithm);
			await Assert.That(certificate.PublicKeyInfo.Encoded).IsEquivalentTo(subjectPublicKeyInfo, CollectionOrdering.Matching);
			await Assert.That(ExportSubjectPublicKeyInfo(key)).IsEquivalentTo(subjectPublicKeyInfo, CollectionOrdering.Matching);
			await Assert.That(certificate.KeyUsage).IsEqualTo(X509KeyUsageFlags.KeyEncipherment);
			await AssertValid(await Validate([anchor], [certificate], CertificateUsage.EmailProtection, time: new DateTimeOffset(2030, 1, 1, 0, 0, 0, TimeSpan.Zero)), certificate, anchor);
		}
	}

	// RFC 9935, Sec. 5: keyEncipherment alone; RFC 8410, Sec. 5: keyAgreement, with encipherOnly or decipherOnly at most.
	[Test]
	[MethodDataSource(nameof(Algorithms))]
	public async Task KeyUsageMustSuitTheKey(PublicKeyAlgorithm algorithm, X509KeyUsageFlags keyUsage)
	{
		using Authority root = Authority.CreateRoot();
		byte[] subjectPublicKeyInfo = NewSubjectPublicKeyInfo(algorithm);
		X509KeyUsageFlags[] valid = keyUsage is X509KeyUsageFlags.KeyAgreement
			? [X509KeyUsageFlags.KeyAgreement, X509KeyUsageFlags.KeyAgreement | X509KeyUsageFlags.EncipherOnly, X509KeyUsageFlags.KeyAgreement | X509KeyUsageFlags.DecipherOnly]
			: [X509KeyUsageFlags.KeyEncipherment];
		X509KeyUsageFlags[] invalid = keyUsage is X509KeyUsageFlags.KeyAgreement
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
	[MethodDataSource(nameof(Algorithms))]
	public async Task KeysOfAnotherLengthAreMalformed(PublicKeyAlgorithm algorithm, X509KeyUsageFlags keyUsage)
	{
		using Authority root = Authority.CreateRoot();
		SubjectPublicKeyInfo info = SubjectPublicKeyInfo.Decode(NewSubjectPublicKeyInfo(algorithm));
		byte[] algorithmIdentifier = info.Algorithm.Encoded.ToArray();
		int length = info.PublicKey.Length;

		using (Assert.Multiple())
		{
			foreach (int other in (int[])[length - 1, length + 1, 0])
			{
				Certificate leaf = IssueLeaf(root, Sequence(algorithmIdentifier, Tlv(0x03, [0x00, .. new byte[other]])), KeyUsage(keyUsage));
				await AssertInvalid(await Validate([root.Certificate], [leaf], CertificateUsage.EmailProtection), [CertificateValidationError.Malformed], CertificatePathEnd.TrustAnchor, $"{other} bytes", [leaf, root.Certificate]);
				await AssertInvalid(await Validate([root.Certificate], [leaf]), [CertificateValidationError.Malformed, CertificateValidationError.NotValidForUsage], CertificatePathEnd.TrustAnchor, $"{other} bytes for TLS", [leaf, root.Certificate]);
			}
		}
	}

	// A key that cannot sign cannot be a CA's, the trust anchor's included, even with keyCertSign and the key usage that the key needs, so such a trust anchor is not named either.
	[Test]
	[MethodDataSource(nameof(Algorithms))]
	public async Task CasCannotHoldTheKeys(PublicKeyAlgorithm algorithm, X509KeyUsageFlags keyUsage)
	{
		using Authority root = Authority.CreateRoot();
		byte[] subjectPublicKeyInfo = NewSubjectPublicKeyInfo(algorithm);
		byte[] intermediateName = Name("CN=Intermediate");
		CertificateExtension[] caExtensions = [BasicConstraints(true), KeyUsage(keyUsage | X509KeyUsageFlags.KeyCertSign), SubjectKeyIdentifier(KeyIdentifierOf(subjectPublicKeyInfo))];
		Certificate intermediate = root.Issue(new Template { Subject = intermediateName, SubjectPublicKeyInfo = subjectPublicKeyInfo, Extensions = [.. caExtensions, AuthorityKeyIdentifier(root.KeyIdentifier)] });
		Certificate anchor = Sign(new Template { Subject = intermediateName, SubjectPublicKeyInfo = subjectPublicKeyInfo, Extensions = caExtensions }, intermediateName, root.Key, root.Algorithm);
		using TrustAnchorCertificateValidator anchors = new([anchor, root.Certificate], SignatureKey.ImportSubjectPublicKeyInfo);

		// Another key signs the leaf in the name of the intermediate, as no signature of its key could exist.
		Certificate leaf = Sign(new Template { Subject = Name("CN=Leaf"), SubjectPublicKeyInfo = ExportSubjectPublicKeyInfo(root.Key), Extensions = [AuthorityKeyIdentifier(KeyIdentifierOf(subjectPublicKeyInfo))] }, intermediateName, root.Key, root.Algorithm);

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

	private static byte[] NewSubjectPublicKeyInfo(PublicKeyAlgorithm algorithm)
	{
		using IDerKey key = algorithm switch
		{
			PublicKeyAlgorithm.MLKem512 => MLKem512.GenerateKey(),
			PublicKeyAlgorithm.MLKem768 => MLKem768.GenerateKey(),
			PublicKeyAlgorithm.MLKem1024 => MLKem1024.GenerateKey(),
			PublicKeyAlgorithm.X25519 => X25519.GenerateKey(),
			PublicKeyAlgorithm.X448 => X448.GenerateKey(),
			_ => throw new ArgumentOutOfRangeException(nameof(algorithm), algorithm, null)
		};

		return ExportSubjectPublicKeyInfo(key);
	}
}
