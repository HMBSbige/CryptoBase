#if NET11_0_OR_GREATER
using CryptoBase.Abstractions.Signatures;
using CryptoBase.Signatures;
using CryptoBase.Signatures.MLDsa;
using CryptoBase.Tests.Signatures.MLDsa;
using CryptoBase.X509;
using System.Security.Cryptography;
using static CryptoBase.Tests.Signatures.SignatureTestUtils;
using static CryptoBase.Tests.TestUtils;
using BclMLDsa = System.Security.Cryptography.MLDsa;

namespace CryptoBase.Tests.X509;

internal sealed class PlatformMLDsaKeyTest
{
	[Test]
	[GenerateGenericTest(typeof(MLDsa44))]
	[GenerateGenericTest(typeof(MLDsa65))]
	[GenerateGenericTest(typeof(MLDsa87))]
	public async Task SignsThroughThePlatformAndVerifiesLikeCryptoBase<T>() where T : class, IMLDsa<T>
	{
		MLDsaTestUtils.SkipUnlessSupported();

		SignatureAlgorithm algorithm = AlgorithmsOf<T>()[0];
		BclMLDsa platform = BclMLDsa.GenerateKey(MLDsaTestUtils.BclAlgorithm<T>());
		byte[] subjectPublicKeyInfo = platform.ExportSubjectPublicKeyInfo();
		using ISignatureKey cryptoBase = SignatureKey.ImportPkcs8PrivateKey(platform.ExportPkcs8PrivateKey());
		using PlatformMLDsaKey key = new(platform);
		byte[] message = CreateDeterministicSource(100);
		int signatureLength = platform.Algorithm.SignatureSizeInBytes;
		byte[] signatureOutput = CreateGuardedBuffer(1, signatureLength);
		int written = key.Sign(algorithm, message, signatureOutput.AsSpan(1));
		byte[] signature = signatureOutput.AsSpan(1, written).ToArray();
		byte[] cryptoBaseSignature = Sign(cryptoBase, algorithm, message);

		using (Assert.Multiple())
		{
			await Assert.That(key.HasPrivateKey).IsTrue();
			await Assert.That(ExportSubjectPublicKeyInfo(key)).IsEquivalentTo(subjectPublicKeyInfo, CollectionOrdering.Matching);

			foreach (SignatureAlgorithm other in Enum.GetValues<SignatureAlgorithm>())
			{
				await Assert.That(key.Supports(other)).IsEqualTo(cryptoBase.Supports(other)).Because(other.ToString());
			}

			await Assert.That(key.GetMaxSignatureLength(algorithm)).IsEqualTo(cryptoBase.GetMaxSignatureLength(algorithm));
			await Assert.That(written).IsEqualTo(signatureLength);
			await AssertOutput(signatureOutput, 1, signature);
			await Assert.That(cryptoBase.Verify(algorithm, message, signature)).IsTrue();
			await Assert.That(key.Verify(algorithm, message, signature)).IsTrue();
			await Assert.That(key.Verify(algorithm, message, cryptoBaseSignature)).IsTrue();
			await Assert.That(key.Verify(algorithm, Flip(message, 0), signature)).IsFalse();
			await Assert.That(key.Verify(algorithm, message, Flip(signature, signature.Length - 1))).IsFalse();
			await Assert.That(key.Verify(algorithm, message, signature.AsSpan(1))).IsFalse();
			await Assert.That(key.Verify(algorithm, message, [.. signature, 0])).IsFalse();
		}
	}

	[Test]
	public async Task DisposeAlsoDisposesThePlatformKey()
	{
		MLDsaTestUtils.SkipUnlessSupported();

		BclMLDsa platform = BclMLDsa.GenerateKey(MLDsaAlgorithm.MLDsa44);
		PlatformMLDsaKey key = new(platform);
		byte[] message = [1, 2, 3];
		byte[] signature = Sign(key, SignatureAlgorithm.MLDsa44, message);
		key.Dispose();
		key.Dispose();

		using (Assert.Multiple())
		{
			await PlatformKeyTest.AssertDisposed(key, SignatureAlgorithm.MLDsa44, message, signature);
			await Assert.That(() => platform.SignData(message)).Throws<ObjectDisposedException>();
		}
	}
}
#endif
