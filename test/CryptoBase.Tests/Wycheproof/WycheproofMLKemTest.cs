using CryptoBase.Abstractions.Kems;
using CryptoBase.Kems.MLKem;
using static CryptoBase.Tests.Kems.KemTestUtils;
using static CryptoBase.Tests.Kems.MLKem.MLKemTestUtils;
using static CryptoBase.Tests.TestUtils;

namespace CryptoBase.Tests.Wycheproof;

[GenerateGenericTest(typeof(MLKem512))]
[GenerateGenericTest(typeof(MLKem768))]
[GenerateGenericTest(typeof(MLKem1024))]
internal sealed class WycheproofMLKemTest<T> where T : class, IKem<T>
{
	private static int Level => 256 * Rank<T>();

	public static IEnumerable<MLKemTestVector> DecapsulationVectors => WycheproofVectors.Load<MLKemTestVector>($"mlkem_{Level}_test.json");

	public static IEnumerable<MLKemEncapsTestVector> EncapsulationVectors => WycheproofVectors.Load<MLKemEncapsTestVector>($"mlkem_{Level}_encaps_test.json");

	public static IEnumerable<MLKemKeyGenTestVector> KeyGenerationVectors => WycheproofVectors.Load<MLKemKeyGenTestVector>($"mlkem_{Level}_keygen_seed_test.json");

	public static IEnumerable<MLKemDecapsValidationTestVector> DecapsulationKeyVectors => WycheproofVectors.Load<MLKemDecapsValidationTestVector>($"mlkem_{Level}_semi_expanded_decaps_test.json");

	// The invalid vectors have a seed or a ciphertext of the wrong length.
	// The valid ones include ciphertexts that decapsulation must reject implicitly.
	[Test]
	[MethodDataSource(nameof(DecapsulationVectors))]
	public async Task Decapsulation(MLKemTestVector vector)
	{
		if (vector.Seed.Length != T.PrivateSeedLength)
		{
			using (Assert.Multiple())
			{
				await Assert.That(vector.Result).IsEqualTo(WycheproofResult.Invalid);
				await Assert.That(() => T.ImportPrivateSeed(vector.Seed)).Throws<ArgumentException>();
			}

			return;
		}

		using T kem = T.ImportPrivateSeed(vector.Seed);

		if (vector.Ek is not null)
		{
			await Assert.That(ExportEncapsulationKey(kem)).IsEquivalentTo(vector.Ek, CollectionOrdering.Matching);
		}

		if (vector.Result is WycheproofResult.Invalid)
		{
			(bool result, byte[] output) = TryDecapsulate(kem, vector.C);

			using (Assert.Multiple())
			{
				await Assert.That(vector.C.Length).IsNotEqualTo(T.CiphertextLength);
				await Assert.That(result).IsFalse();
				await Assert.That(output).All(static value => value is DestinationSentinel);
			}

			return;
		}

		await Assert.That(Decapsulate(kem, vector.C)).IsEquivalentTo(vector.K, CollectionOrdering.Matching);
	}

	// The invalid vectors have an encapsulation key of the wrong length or with a coefficient of q or more.
	[Test]
	[MethodDataSource(nameof(EncapsulationVectors))]
	public async Task Encapsulation(MLKemEncapsTestVector vector)
	{
		if (vector.Result is WycheproofResult.Invalid)
		{
			await Assert.That(() => T.ImportEncapsulationKey(vector.Ek)).Throws<ArgumentException>();
			return;
		}

		using T kem = T.ImportEncapsulationKey(vector.Ek);
		(byte[] ciphertext, byte[] sharedSecret) = Encapsulate(kem, vector.M);

		using (Assert.Multiple())
		{
			await Assert.That(ciphertext).IsEquivalentTo(vector.C, CollectionOrdering.Matching);
			await Assert.That(sharedSecret).IsEquivalentTo(vector.K, CollectionOrdering.Matching);
			await Assert.That(ExportEncapsulationKey(kem)).IsEquivalentTo(vector.Ek, CollectionOrdering.Matching);
		}
	}

	[Test]
	[MethodDataSource(nameof(KeyGenerationVectors))]
	public async Task KeyGeneration(MLKemKeyGenTestVector vector)
	{
		await Assert.That(vector.Result).IsEqualTo(WycheproofResult.Valid);

		using T kem = T.ImportPrivateSeed(vector.Seed);
		using T imported = T.ImportDecapsulationKey(vector.Dk);

		using (Assert.Multiple())
		{
			await Assert.That(ExportEncapsulationKey(kem)).IsEquivalentTo(vector.Ek, CollectionOrdering.Matching);
			await Assert.That(ExportDecapsulationKey(kem)).IsEquivalentTo(vector.Dk, CollectionOrdering.Matching);
			await Assert.That(ExportPrivateSeed(kem)).IsEquivalentTo(vector.Seed, CollectionOrdering.Matching);
			await Assert.That(ExportEncapsulationKey(imported)).IsEquivalentTo(vector.Ek, CollectionOrdering.Matching);
			await Assert.That(ExportDecapsulationKey(imported)).IsEquivalentTo(vector.Dk, CollectionOrdering.Matching);
		}
	}

	// The invalid vectors have a ciphertext or a decapsulation key of the wrong length, or a decapsulation key whose hash or embedded encapsulation key was corrupted.
	[Test]
	[MethodDataSource(nameof(DecapsulationKeyVectors))]
	public async Task DecapsulationKey(MLKemDecapsValidationTestVector vector)
	{
		if (vector.Flags.Contains("IncorrectCiphertextLength"))
		{
			using T valid = T.ImportDecapsulationKey(vector.Dk);
			(bool result, byte[] output) = TryDecapsulate(valid, vector.C);

			using (Assert.Multiple())
			{
				await Assert.That(vector.Result).IsEqualTo(WycheproofResult.Invalid);
				await Assert.That(vector.C.Length).IsNotEqualTo(T.CiphertextLength);
				await Assert.That(result).IsFalse();
				await Assert.That(output).All(static value => value is DestinationSentinel);
			}

			return;
		}

		if (vector.Result is WycheproofResult.Invalid)
		{
			await Assert.That(() => T.ImportDecapsulationKey(vector.Dk)).Throws<ArgumentException>();
			return;
		}

		byte[] expected = vector.K ?? throw new InvalidOperationException("A valid vector has a shared secret.");
		using T kem = T.ImportDecapsulationKey(vector.Dk);

		using (Assert.Multiple())
		{
			await Assert.That(ExportEncapsulationKey(kem)).IsEquivalentTo(vector.Ek, CollectionOrdering.Matching);
			await Assert.That(ExportDecapsulationKey(kem)).IsEquivalentTo(vector.Dk, CollectionOrdering.Matching);
			await Assert.That(Decapsulate(kem, vector.C)).IsEquivalentTo(expected, CollectionOrdering.Matching);
		}
	}
}
