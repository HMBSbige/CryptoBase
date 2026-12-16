using CryptoBase.Abstractions.Signatures;
using CryptoBase.Tests.Rsa;
using CryptoBase.X509;
using System.Security.Cryptography;
using static CryptoBase.Tests.Signatures.SignatureTestUtils;
using static CryptoBase.Tests.TestUtils;
#if NET11_0_OR_GREATER
using CryptoBase.Tests.Signatures.MLDsa;
using BclMLDsa = System.Security.Cryptography.MLDsa;
#endif

namespace CryptoBase.Tests.X509;

// What the platform keys of every type do alike.
public class PlatformKeyTest
{
	public static IEnumerable<Func<PlatformKeyCase>> Cases()
	{
		yield return static () => new PlatformKeyCase("ECDSA", static () => new PlatformEcdsaKey(ECDsa.Create(ECCurve.NamedCurves.nistP256)), static () => new PlatformEcdsaKey(null!), SignatureAlgorithm.EcdsaSha256, [SignatureAlgorithm.MLDsa44, SignatureAlgorithm.RsaPssSha256]);
		yield return static () => new PlatformKeyCase("RSA", static () => new PlatformRsaKey(RsaTestUtils.CreateBclKey()), static () => new PlatformRsaKey(null!), SignatureAlgorithm.RsaPssSha256, [SignatureAlgorithm.EcdsaSha256, SignatureAlgorithm.MLDsa44]);
#if NET11_0_OR_GREATER
		yield return static () => new PlatformKeyCase("ML-DSA", static () =>
		{
			MLDsaTestUtils.SkipUnlessSupported();
			return new PlatformMLDsaKey(BclMLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65));
		}, static () => new PlatformMLDsaKey(null!), SignatureAlgorithm.MLDsa65, [SignatureAlgorithm.MLDsa44, SignatureAlgorithm.MLDsa87, SignatureAlgorithm.EcdsaSha256]);
#endif
	}

	[Test]
	[MethodDataSource(nameof(Cases))]
	public async Task NeverExportsThePrivateKey(PlatformKeyCase @case)
	{
		using ISignatureKey key = @case.Create();
		byte[] destination = CreateGuardedBuffer(0, 5000);

		using (Assert.Multiple())
		{
			await Assert.That(() => key.Pkcs8PrivateKeyLength).ThrowsExactly<InvalidOperationException>();
			await Assert.That(() => key.ExportPkcs8PrivateKey(destination)).ThrowsExactly<InvalidOperationException>();
			await Assert.That(destination).All(static value => value is DestinationSentinel);
		}
	}

	[Test]
	[MethodDataSource(nameof(Cases))]
	public async Task InvalidArgumentsThrowBeforeWriting(PlatformKeyCase @case)
	{
		using ISignatureKey key = @case.Create();
		byte[] signature = CreateGuardedBuffer(0, 5000);
		byte[] message = [1, 2, 3];

		using (Assert.Multiple())
		{
			foreach (SignatureAlgorithm algorithm in (SignatureAlgorithm[])[.. @case.OtherAlgorithms, 0, (SignatureAlgorithm)int.MaxValue])
			{
				await Assert.That(() => key.Sign(algorithm, message, signature)).Throws<ArgumentException>().WithParameterName("algorithm").Because(algorithm.ToString());
				await Assert.That(() => key.Verify(algorithm, message, signature)).Throws<ArgumentException>().WithParameterName("algorithm").Because(algorithm.ToString());
				await Assert.That(() => key.GetMaxSignatureLength(algorithm)).Throws<ArgumentException>().WithParameterName("algorithm").Because(algorithm.ToString());
			}

			foreach (int shortfall in (int[])[1, int.MaxValue])
			{
				byte[] shortSignature = ShortBuffer(key.GetMaxSignatureLength(@case.Algorithm), shortfall);
				byte[] shortSubjectPublicKeyInfo = ShortBuffer(key.SubjectPublicKeyInfoLength, shortfall);

				await Assert.That(() => key.Sign(@case.Algorithm, message, shortSignature)).Throws<ArgumentException>().WithParameterName("destination");
				await Assert.That(() => key.ExportSubjectPublicKeyInfo(shortSubjectPublicKeyInfo)).Throws<ArgumentException>().WithParameterName("destination");
				await Assert.That(shortSignature).All(static value => value is DestinationSentinel);
				await Assert.That(shortSubjectPublicKeyInfo).All(static value => value is DestinationSentinel);
			}

			await Assert.That(signature).All(static value => value is DestinationSentinel);
			await Assert.That(@case.CreateWithNull).ThrowsExactly<ArgumentNullException>();
		}
	}

	[Test]
	[MethodDataSource(nameof(Cases))]
	public async Task SignsConcurrently(PlatformKeyCase @case)
	{
		using ISignatureKey key = @case.Create();
		byte[] message = CreateDeterministicSource(64);

		bool[] verified = await Task.WhenAll(Enumerable.Range(0, 32).Select(_ => Task.Run(() => key.Verify(@case.Algorithm, message, Sign(key, @case.Algorithm, message)))));

		await Assert.That(verified).All(static value => value);
	}

	internal static async Task AssertDisposed(ISignatureKey key, SignatureAlgorithm algorithm, byte[] message, byte[] signature)
	{
		byte[] destination = new byte[5000];
		await Assert.That(() => key.HasPrivateKey).ThrowsExactly<ObjectDisposedException>();
		await Assert.That(() => key.SubjectPublicKeyInfoLength).ThrowsExactly<ObjectDisposedException>();
		await Assert.That(() => key.Pkcs8PrivateKeyLength).ThrowsExactly<ObjectDisposedException>();
		await Assert.That(() => key.Supports(algorithm)).ThrowsExactly<ObjectDisposedException>();
		await Assert.That(() => key.GetMaxSignatureLength(algorithm)).ThrowsExactly<ObjectDisposedException>();
		await Assert.That(() => key.Sign(algorithm, message, destination)).ThrowsExactly<ObjectDisposedException>();
		await Assert.That(() => key.Verify(algorithm, message, signature)).ThrowsExactly<ObjectDisposedException>();
		await Assert.That(() => key.ExportSubjectPublicKeyInfo(destination)).ThrowsExactly<ObjectDisposedException>();
		await Assert.That(() => key.ExportPkcs8PrivateKey(destination)).ThrowsExactly<ObjectDisposedException>();
	}

	// Create makes a key that signs with Algorithm and refuses OtherAlgorithms, and CreateWithNull passes its constructor null for the platform key.
	public sealed record PlatformKeyCase(string Name, Func<ISignatureKey> Create, Func<ISignatureKey> CreateWithNull, SignatureAlgorithm Algorithm, SignatureAlgorithm[] OtherAlgorithms)
	{
		public override string ToString()
		{
			return Name;
		}
	}
}
