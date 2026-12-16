using CryptoBase.Abstractions;
using CryptoBase.Kems.MLKem;
using CryptoBase.X509;
using System.Security.Cryptography.X509Certificates;
using static CryptoBase.Tests.TestUtils;
using static CryptoBase.Tests.X509.TrustAnchorCertificateValidatorTest;
using static CryptoBase.Tests.X509.X509TestUtils;

namespace CryptoBase.Tests.X509;

public class Rfc9935Test
{
	// RFC 9935, Appendix C.3: the certificate for each public key of Appendix C.2, which the ML-DSA key of RFC 9881 of the same security category issues, with a critical key usage extension that asserts keyEncipherment.
	// OpenSSL 3.5.9 verifies each against its issuer for S/MIME encryption.
	[Test]
	[Arguments(512, PublicKeyAlgorithm.MLKem512, "rfc9881-mldsa44.pem")]
	[Arguments(768, PublicKeyAlgorithm.MLKem768, "rfc9881-mldsa65.pem")]
	[Arguments(1024, PublicKeyAlgorithm.MLKem1024, "rfc9881-mldsa87.pem")]
	public async Task Rfc9935CertificatesValidateForEmailProtection(int parameterSet, PublicKeyAlgorithm algorithm, string issuer)
	{
		Certificate certificate = ReadCertificate($"rfc9935-mlkem{parameterSet}-certificate.pem");
		byte[] subjectPublicKeyInfo = PemBlock(ReadResource($"rfc9935-mlkem{parameterSet}.pem"), "PUBLIC KEY");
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
}
