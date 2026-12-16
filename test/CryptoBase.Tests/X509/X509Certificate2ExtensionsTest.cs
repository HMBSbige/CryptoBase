#pragma warning disable SYSLIB5006

using CryptoBase.Abstractions.Signatures;
using CryptoBase.Signatures;
using CryptoBase.Signatures.Ecdsa;
#if NET11_0_OR_GREATER
using CryptoBase.Signatures.MLDsa;
using CryptoBase.Tests.Signatures.MLDsa;
#endif
using CryptoBase.Tests.EllipticCurves;
using CryptoBase.Tests.Rsa;
using CryptoBase.X509;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using static CryptoBase.Tests.Signatures.SignatureTestUtils;
using static CryptoBase.Tests.TestUtils;
using static CryptoBase.Tests.X509.X509TestUtils;
using BclMLDsa = System.Security.Cryptography.MLDsa;

namespace CryptoBase.Tests.X509;

internal sealed class X509Certificate2ExtensionsTest
{
	// The private key stays with the platform even though the platform could export it, and the key outlives the certificate.
	[Test]
	[GenerateGenericTest(typeof(EcdsaP256))]
	[GenerateGenericTest(typeof(EcdsaP384))]
	[GenerateGenericTest(typeof(EcdsaP521))]
	public async Task PrivateKeysSignThroughThePlatform<T>() where T : class, IEcdsa<T>
	{
		using ECDsa platform = ECDsa.Create(EcdsaCurve<T>());
		using ISignatureKey key = TakeKeyAndDispose(BclSelfSigned(platform, HashAlgorithmName.SHA256), out byte[] subjectPublicKeyInfo);

		await VerifyEcdsaKey(key, subjectPublicKeyInfo);
	}

	[Test]
	public async Task NonExportableKeysSignThroughThePlatform()
	{
		if (!OperatingSystem.IsWindows())
		{
			Skip.Test("Non-exportable keys are created through CNG.");
			return;
		}

		// CopyWithPrivateKey would export an ephemeral key, so the key is persisted under a unique name until the test deletes it.
		CngKey cngKey = CngKey.Create(CngAlgorithm.ECDsaP256, $"CryptoBase.Tests.{Guid.NewGuid():N}", new CngKeyCreationParameters { ExportPolicy = CngExportPolicies.None });

		try
		{
			using ECDsaCng platform = new(cngKey);
			using X509Certificate2 certificate = BclSelfSigned(platform, HashAlgorithmName.SHA256);
			using ISignatureKey key = certificate.GetSignaturePrivateKey();

			// SignatureKey.TryImportPrivateKey gives false, so the caller keeps the platform key.
			await Assert.That(SignatureKey.TryImportPrivateKey(certificate, out _)).IsFalse();
			await VerifyEcdsaKey(key, certificate.PublicKey.ExportSubjectPublicKeyInfo());
		}
		finally
		{
			cngKey.Delete();
		}
	}

	// An RSA key signs through the platform with both paddings, even though the platform could export it, and outlives the certificate.
	[Test]
	public async Task RsaPrivateKeysSignThroughThePlatform()
	{
		using RSA platform = RsaTestUtils.CreateBclKey();
		using ISignatureKey key = TakeKeyAndDispose(BclSelfSigned(platform, SignatureAlgorithm.RsaPkcs1Sha256), out byte[] subjectPublicKeyInfo);

		await VerifyRsaKey(key, subjectPublicKeyInfo);
	}

	[Test]
	public async Task NonExportableRsaKeysSignThroughThePlatform()
	{
		if (!OperatingSystem.IsWindows())
		{
			Skip.Test("Non-exportable keys are created through CNG.");
			return;
		}

		CngKey cngKey = CngKey.Create(CngAlgorithm.Rsa, $"CryptoBase.Tests.{Guid.NewGuid():N}", new CngKeyCreationParameters { ExportPolicy = CngExportPolicies.None, Parameters = { new CngProperty("Length", BitConverter.GetBytes(2048), CngPropertyOptions.None) } });

		try
		{
			using RSACng platform = new(cngKey);
			using X509Certificate2 certificate = BclSelfSigned(platform, SignatureAlgorithm.RsaPssSha256);
			using ISignatureKey key = certificate.GetSignaturePrivateKey();
			using RSA? exported = certificate.GetRSAPrivateKey();

			await Assert.That(() => exported?.ExportPkcs8PrivateKey()).Throws<CryptographicException>();
			await VerifyRsaKey(key, certificate.PublicKey.ExportSubjectPublicKeyInfo());
		}
		finally
		{
			cngKey.Delete();
		}
	}

#if NET11_0_OR_GREATER
	[Test]
	[GenerateGenericTest(typeof(MLDsa44))]
	[GenerateGenericTest(typeof(MLDsa65))]
	[GenerateGenericTest(typeof(MLDsa87))]
	public async Task MLDsaPrivateKeysSignThroughThePlatform<T>() where T : class, IMLDsa<T>
	{
		MLDsaTestUtils.SkipUnlessSupported();

		SignatureAlgorithm algorithm = AlgorithmsOf<T>()[0];
		using BclMLDsa platform = BclMLDsa.GenerateKey(MLDsaTestUtils.BclAlgorithm<T>());
		using X509Certificate2 certificate = new CertificateRequest("CN=Test", platform).CreateSelfSigned(Now.AddDays(-1), Now.AddDays(1));
		using ISignatureKey key = certificate.GetSignaturePrivateKey();
		byte[] message = "message"u8.ToArray();
		byte[] signature = Sign(key, algorithm, message);

		using (Assert.Multiple())
		{
			await Assert.That(key).IsTypeOf<PlatformMLDsaKey>();
			await Assert.That(key.HasPrivateKey).IsTrue();
			await Assert.That(ExportSubjectPublicKeyInfo(key)).IsEquivalentTo(certificate.PublicKey.ExportSubjectPublicKeyInfo(), CollectionOrdering.Matching);
			await Assert.That(platform.VerifyData(message, signature)).IsTrue();
			await Assert.That(key.Verify(algorithm, message, signature)).IsTrue();
		}
	}
#endif

	[Test]
	public async Task OtherPrivateKeysAreNotSupported()
	{
		using ECDsa ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		using X509Certificate2 withKey = BclSelfSigned(ecdsa, HashAlgorithmName.SHA256);
		using X509Certificate2 withoutKey = X509CertificateLoader.LoadCertificate(withKey.RawDataMemory.Span);
		using RSA largeExponent = RsaWithLargeExponent();
		using X509Certificate2 largeExponentCertificate = BclSelfSigned(largeExponent, SignatureAlgorithm.RsaPkcs1Sha256);

		using (Assert.Multiple())
		{
			await Assert.That(withoutKey.GetSignaturePrivateKey).Throws<ArgumentException>().WithParameterName("certificate");
			await Assert.That(static () => X509Certificate2Extensions.GetSignaturePrivateKey(null!)).ThrowsExactly<ArgumentNullException>();

			// RSA whose public exponent has more than 33 bits.
			await Assert.That(largeExponentCertificate.GetSignaturePrivateKey).ThrowsExactly<NotSupportedException>();

#if !NET11_0_OR_GREATER
			if (BclMLDsa.IsSupported)
			{
				using BclMLDsa mlDsa = BclMLDsa.GenerateKey(MLDsaAlgorithm.MLDsa44);
				using X509Certificate2 mlDsaCertificate = new CertificateRequest("CN=ML-DSA", mlDsa).CreateSelfSigned(Now.AddDays(-1), Now.AddDays(1));
				await Assert.That(mlDsaCertificate.GetSignaturePrivateKey).ThrowsExactly<NotSupportedException>();
			}
#endif
		}
	}

	private static ISignatureKey TakeKeyAndDispose(X509Certificate2 certificate, out byte[] subjectPublicKeyInfo)
	{
		using (certificate)
		{
			subjectPublicKeyInfo = certificate.PublicKey.ExportSubjectPublicKeyInfo();
			return certificate.GetSignaturePrivateKey();
		}
	}

	private static async Task VerifyEcdsaKey(ISignatureKey key, byte[] subjectPublicKeyInfo)
	{
		byte[] message = "message"u8.ToArray();
		byte[] signature = Sign(key, SignatureAlgorithm.EcdsaSha384, message);
		using ECDsa publicKey = ECDsa.Create();
		publicKey.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo, out _);

		using (Assert.Multiple())
		{
			await Assert.That(key).IsTypeOf<PlatformEcdsaKey>();
			await Assert.That(key.HasPrivateKey).IsTrue();
			await Assert.That(ExportSubjectPublicKeyInfo(key)).IsEquivalentTo(subjectPublicKeyInfo, CollectionOrdering.Matching);
			await Assert.That(publicKey.VerifyData(message, signature, HashAlgorithmName.SHA384, DSASignatureFormat.Rfc3279DerSequence)).IsTrue();
			await Assert.That(key.Verify(SignatureAlgorithm.EcdsaSha384, message, signature)).IsTrue();
		}
	}

	private static async Task VerifyRsaKey(ISignatureKey key, byte[] subjectPublicKeyInfo)
	{
		byte[] message = "message"u8.ToArray();
		using RSA publicKey = RSA.Create();
		publicKey.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo, out _);

		using (Assert.Multiple())
		{
			await Assert.That(key).IsTypeOf<PlatformRsaKey>();
			await Assert.That(key.HasPrivateKey).IsTrue();
			await Assert.That(ExportSubjectPublicKeyInfo(key)).IsEquivalentTo(subjectPublicKeyInfo, CollectionOrdering.Matching);

			foreach (SignatureAlgorithm algorithm in RsaTestUtils.Algorithms)
			{
				(HashAlgorithmName hash, RSASignaturePadding padding, _) = RsaTestUtils.ParametersOf(algorithm);
				byte[] signature = Sign(key, algorithm, message);

				await Assert.That(publicKey.VerifyData(message, signature, hash, padding)).IsTrue().Because(algorithm.ToString());
				await Assert.That(key.Verify(algorithm, message, signature)).IsTrue().Because(algorithm.ToString());
			}
		}
	}

	// The key of RsaTestUtils.PrivateParameters with a public exponent of 40 bits instead, which the platform takes.
	private static RSA RsaWithLargeExponent()
	{
		RSAParameters parameters = RsaTestUtils.PrivateParameters();
		BigInteger p = RsaTestUtils.Os2Ip(parameters.P);
		BigInteger q = RsaTestUtils.Os2Ip(parameters.Q);
		BigInteger lambda = (p - 1) * (q - 1) / BigInteger.GreatestCommonDivisor(p - 1, q - 1);
		BigInteger e = (BigInteger.One << 39) + 1;

		while (!BigInteger.GreatestCommonDivisor(e, lambda).IsOne)
		{
			e += 2;
		}

		BigInteger d = ECReference.Inverse(e, lambda);
		int halfLength = parameters.P!.Length;
		return RSA.Create(parameters with
		{
			Exponent = e.ToByteArray(true, true),
			D = RsaTestUtils.I2Osp(d, parameters.D!.Length),
			DP = RsaTestUtils.I2Osp(d % (p - 1), halfLength),
			DQ = RsaTestUtils.I2Osp(d % (q - 1), halfLength)
		});
	}
}
