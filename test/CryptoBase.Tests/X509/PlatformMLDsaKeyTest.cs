#if NET11_0_OR_GREATER
using CryptoBase.Abstractions.Signatures;
using CryptoBase.Signatures;
using CryptoBase.Tests.Signatures.MLDsa;
using CryptoBase.X509;
using System.Security.Cryptography;
using static CryptoBase.Tests.Signatures.SignatureTestUtils;
using static CryptoBase.Tests.TestUtils;
using BclMLDsa = System.Security.Cryptography.MLDsa;

namespace CryptoBase.Tests.X509;

public class PlatformMLDsaKeyTest
{
	public static IEnumerable<Func<(MLDsaAlgorithm PlatformAlgorithm, SignatureAlgorithm Algorithm)>> Cases()
	{
		yield return static () => (MLDsaAlgorithm.MLDsa44, SignatureAlgorithm.MLDsa44);
		yield return static () => (MLDsaAlgorithm.MLDsa65, SignatureAlgorithm.MLDsa65);
		yield return static () => (MLDsaAlgorithm.MLDsa87, SignatureAlgorithm.MLDsa87);
	}

	[Test]
	[MethodDataSource(nameof(Cases))]
	public async Task SignsThroughThePlatformAndVerifiesLikeCryptoBase(MLDsaAlgorithm platformAlgorithm, SignatureAlgorithm algorithm)
	{
		MLDsaTestUtils.SkipUnlessSupported();

		BclMLDsa platform = BclMLDsa.GenerateKey(platformAlgorithm);
		byte[] subjectPublicKeyInfo = platform.ExportSubjectPublicKeyInfo();
		using ISignatureKey cryptoBase = SignatureKey.ImportPkcs8PrivateKey(platform.ExportPkcs8PrivateKey());
		using PlatformMLDsaKey key = new(platform);
		byte[] message = CreateDeterministicSource(100);
		int signatureLength = platformAlgorithm.SignatureSizeInBytes;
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
	public async Task NeverExportsThePrivateKey()
	{
		MLDsaTestUtils.SkipUnlessSupported();

		using PlatformMLDsaKey key = new(BclMLDsa.GenerateKey(MLDsaAlgorithm.MLDsa44));
		byte[] destination = CreateGuardedBuffer(0, 5000);

		using (Assert.Multiple())
		{
			await Assert.That(() => key.Pkcs8PrivateKeyLength).ThrowsExactly<InvalidOperationException>();
			await Assert.That(() => key.ExportPkcs8PrivateKey(destination)).ThrowsExactly<InvalidOperationException>();
			await Assert.That(destination).All(static value => value is DestinationSentinel);
		}
	}

	[Test]
	public async Task InvalidArgumentsThrowBeforeWriting()
	{
		MLDsaTestUtils.SkipUnlessSupported();

		using PlatformMLDsaKey key = new(BclMLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65));
		byte[] signature = CreateGuardedBuffer(0, 5000);
		byte[] message = [1, 2, 3];

		using (Assert.Multiple())
		{
			foreach (SignatureAlgorithm algorithm in (SignatureAlgorithm[])[SignatureAlgorithm.MLDsa44, SignatureAlgorithm.MLDsa87, SignatureAlgorithm.EcdsaSha256, 0])
			{
				await Assert.That(() => key.Sign(algorithm, message, signature)).Throws<ArgumentException>().WithParameterName("algorithm");
				await Assert.That(() => key.Verify(algorithm, message, signature)).Throws<ArgumentException>().WithParameterName("algorithm");
				await Assert.That(() => key.GetMaxSignatureLength(algorithm)).Throws<ArgumentException>().WithParameterName("algorithm");
			}

			foreach (int shortfall in (int[])[1, int.MaxValue])
			{
				byte[] shortSignature = ShortBuffer(key.GetMaxSignatureLength(SignatureAlgorithm.MLDsa65), shortfall);
				byte[] shortSubjectPublicKeyInfo = ShortBuffer(key.SubjectPublicKeyInfoLength, shortfall);

				await Assert.That(() => key.Sign(SignatureAlgorithm.MLDsa65, message, shortSignature)).Throws<ArgumentException>().WithParameterName("destination");
				await Assert.That(() => key.ExportSubjectPublicKeyInfo(shortSubjectPublicKeyInfo)).Throws<ArgumentException>().WithParameterName("destination");
				await Assert.That(shortSignature).All(static value => value is DestinationSentinel);
				await Assert.That(shortSubjectPublicKeyInfo).All(static value => value is DestinationSentinel);
			}

			await Assert.That(signature).All(static value => value is DestinationSentinel);
			await Assert.That(() => new PlatformMLDsaKey(null!)).ThrowsExactly<ArgumentNullException>();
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
			await Assert.That(() => key.HasPrivateKey).ThrowsExactly<ObjectDisposedException>();
			await Assert.That(() => key.SubjectPublicKeyInfoLength).ThrowsExactly<ObjectDisposedException>();
			await Assert.That(() => key.Pkcs8PrivateKeyLength).ThrowsExactly<ObjectDisposedException>();
			await Assert.That(() => key.Supports(SignatureAlgorithm.MLDsa44)).ThrowsExactly<ObjectDisposedException>();
			await Assert.That(() => key.GetMaxSignatureLength(SignatureAlgorithm.MLDsa44)).ThrowsExactly<ObjectDisposedException>();
			await Assert.That(() => key.Sign(SignatureAlgorithm.MLDsa44, message, new byte[signature.Length])).ThrowsExactly<ObjectDisposedException>();
			await Assert.That(() => key.Verify(SignatureAlgorithm.MLDsa44, message, signature)).ThrowsExactly<ObjectDisposedException>();
			await Assert.That(() => key.ExportSubjectPublicKeyInfo(new byte[5000])).ThrowsExactly<ObjectDisposedException>();
			await Assert.That(() => key.ExportPkcs8PrivateKey(new byte[5000])).ThrowsExactly<ObjectDisposedException>();
			await Assert.That(() => platform.SignData(message)).Throws<ObjectDisposedException>();
		}
	}

	[Test]
	public async Task SignsConcurrently()
	{
		MLDsaTestUtils.SkipUnlessSupported();

		using PlatformMLDsaKey key = new(BclMLDsa.GenerateKey(MLDsaAlgorithm.MLDsa44));
		byte[] message = CreateDeterministicSource(64);

		bool[] verified = await Task.WhenAll(Enumerable.Range(0, 32).Select(_ => Task.Run(() => key.Verify(SignatureAlgorithm.MLDsa44, message, Sign(key, SignatureAlgorithm.MLDsa44, message)))));

		await Assert.That(verified).All(static value => value);
	}
}
#endif
