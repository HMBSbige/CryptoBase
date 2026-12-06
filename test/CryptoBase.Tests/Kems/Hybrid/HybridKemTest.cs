using CryptoBase.Abstractions.Kems;
using CryptoBase.Kems.Hybrid;
using static CryptoBase.Tests.Kems.Hybrid.ECMLKemTestUtils;
using static CryptoBase.Tests.Kems.KemTestUtils;
using static CryptoBase.Tests.TestUtils;

namespace CryptoBase.Tests.Kems.Hybrid;

[GenerateGenericTest(typeof(SecP256r1MLKem768))]
[GenerateGenericTest(typeof(SecP384r1MLKem1024))]
[GenerateGenericTest(typeof(X25519MLKem768))]
public class HybridKemTest<T> where T : class, IKem<T>
{
	[Test]
	public async Task KeyOperationsDoNotAllocate()
	{
		// Without optimization, every read of a constant ReadOnlySpan, such as a field constant or the zetas, allocates a field handle.
		SkipUnlessOptimized<T>();

		using T kem = T.GenerateKey();
		byte[] seed = new byte[T.PrivateSeedLength];
		byte[] decapsulationKey = new byte[T.DecapsulationKeyLength];
		byte[] encapsulationKey = new byte[T.EncapsulationKeyLength];
		byte[] ciphertext = new byte[T.CiphertextLength];
		byte[] invalidCiphertext = KemCiphertextChecks.Of<T>().InvalidCiphertexts[0];
		byte[] sharedSecret = new byte[T.SharedSecretLength];
		byte[] decapsulated = new byte[T.SharedSecretLength];

		bool results = Exercise(kem, seed, decapsulationKey, encapsulationKey, ciphertext, invalidCiphertext, sharedSecret, decapsulated);
		long before = GC.GetAllocatedBytesForCurrentThread();
		results &= Exercise(kem, seed, decapsulationKey, encapsulationKey, ciphertext, invalidCiphertext, sharedSecret, decapsulated);
		long allocated = GC.GetAllocatedBytesForCurrentThread() - before;

		using (Assert.Multiple())
		{
			await Assert.That(allocated).IsZero();
			await Assert.That(results).IsTrue();
			await Assert.That(decapsulated).IsEquivalentTo(sharedSecret, CollectionOrdering.Matching);
		}
	}

	[Test]
	public async Task DisposeErasesTheKey()
	{
		string[] fields = typeof(T) == typeof(X25519MLKem768) ? ["_mlKemKey", "_x25519Key"] : ["_ecKey", "_mlKemKey"];
		T generated = T.GenerateKey();
		T fromDecapsulationKey = T.ImportDecapsulationKey(ExportDecapsulationKey(generated));
		T fromEncapsulationKey = T.ImportEncapsulationKey(ExportEncapsulationKey(generated));

		foreach (T kem in (T[])[generated, fromDecapsulationKey, fromEncapsulationKey])
		{
			Dictionary<string, byte[]> before = KeyContents(kem);
			kem.Dispose();
			Dictionary<string, byte[]> after = KeyContents(kem);

			using (Assert.Multiple())
			{
				await Assert.That(before.Keys).IsEquivalentTo(fields);
				await Assert.That(before.Values).All(static bytes => bytes.AsSpan().ContainsAnyExcept((byte)0));
				await Assert.That(after.Values).All(static bytes => !bytes.AsSpan().ContainsAnyExcept((byte)0));
			}
		}
	}

	private static bool Exercise(T kem, byte[] seed, byte[] decapsulationKey, byte[] encapsulationKey, byte[] ciphertext, byte[] invalidCiphertext, byte[] sharedSecret, byte[] decapsulated)
	{
		bool results = true;

		for (int i = 0; i < 4; ++i)
		{
			kem.ExportPrivateSeed(seed);
			kem.ExportDecapsulationKey(decapsulationKey);
			kem.ExportEncapsulationKey(encapsulationKey);
			kem.Encapsulate(ciphertext, sharedSecret);
			results &= !kem.TryDecapsulate(invalidCiphertext, decapsulated);
			results &= kem.TryDecapsulate(ciphertext, decapsulated);
		}

		return results;
	}
}
