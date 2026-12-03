#pragma warning disable SYSLIB5006

using CryptoBase.Abstractions;
using CryptoBase.Abstractions.Kems;
using CryptoBase.Kems.MLKem;
using System.Security.Cryptography;
using static CryptoBase.Tests.Kems.KemTestUtils;
using static CryptoBase.Tests.Kems.MLKem.MLKemTestUtils;
using static CryptoBase.Tests.TestUtils;
using BclMLKem = System.Security.Cryptography.MLKem;

namespace CryptoBase.Tests.Kems.MLKem;

// Differential tests against the platform implementation, where there is one.
[GenerateGenericTest(typeof(MLKem512))]
[GenerateGenericTest(typeof(MLKem768))]
[GenerateGenericTest(typeof(MLKem1024))]
internal sealed class MLKemBclTest<T> where T : class, IKem<T>, IDerKey<T>
{
	private const int Iterations = 8;

	[Test]
	public async Task SeedsExpandToTheSameKeys()
	{
		SkipUnlessSupported();

		for (int i = 0; i < Iterations; ++i)
		{
			byte[] seed = RandomNumberGenerator.GetBytes(T.PrivateSeedLength);
			using T kem = T.ImportPrivateSeed(seed);
			using BclMLKem bcl = BclMLKem.ImportPrivateSeed(BclAlgorithm<T>(), seed);

			using (Assert.Multiple())
			{
				await Assert.That(ExportEncapsulationKey(kem)).IsEquivalentTo(bcl.ExportEncapsulationKey(), CollectionOrdering.Matching);
				await Assert.That(ExportDecapsulationKey(kem)).IsEquivalentTo(bcl.ExportDecapsulationKey(), CollectionOrdering.Matching);
			}
		}
	}

	[Test]
	public async Task EachDecapsulatesWhatTheOtherEncapsulates()
	{
		SkipUnlessSupported();

		for (int i = 0; i < Iterations; ++i)
		{
			using T kem = T.GenerateKey();
			using BclMLKem bcl = BclMLKem.ImportPrivateSeed(BclAlgorithm<T>(), ExportPrivateSeed(kem));

			(byte[] ciphertext, byte[] sharedSecret) = Encapsulate(kem);
			bcl.Encapsulate(out byte[] bclCiphertext, out byte[] bclSharedSecret);

			using (Assert.Multiple())
			{
				await Assert.That(bcl.Decapsulate(ciphertext)).IsEquivalentTo(sharedSecret, CollectionOrdering.Matching);
				await Assert.That(Decapsulate(kem, bclCiphertext)).IsEquivalentTo(bclSharedSecret, CollectionOrdering.Matching);
			}
		}
	}

	[Test]
	public async Task ImportsPlatformGeneratedKeys()
	{
		SkipUnlessSupported();

		for (int i = 0; i < Iterations; ++i)
		{
			using BclMLKem bcl = BclMLKem.GenerateKey(BclAlgorithm<T>());
			byte[] seed = bcl.ExportPrivateSeed();
			byte[] decapsulationKey = bcl.ExportDecapsulationKey();
			byte[] encapsulationKey = bcl.ExportEncapsulationKey();

			using T fromSeed = T.ImportPrivateSeed(seed);
			using T fromDecapsulationKey = T.ImportDecapsulationKey(decapsulationKey);
			using T fromEncapsulationKey = T.ImportEncapsulationKey(encapsulationKey);
			(byte[] ciphertext, byte[] sharedSecret) = Encapsulate(fromEncapsulationKey);
			bcl.Encapsulate(out byte[] bclCiphertext, out byte[] bclSharedSecret);

			using (Assert.Multiple())
			{
				await Assert.That(ExportDecapsulationKey(fromSeed)).IsEquivalentTo(decapsulationKey, CollectionOrdering.Matching);
				await Assert.That(ExportEncapsulationKey(fromDecapsulationKey)).IsEquivalentTo(encapsulationKey, CollectionOrdering.Matching);
				await Assert.That(bcl.Decapsulate(ciphertext)).IsEquivalentTo(sharedSecret, CollectionOrdering.Matching);
				await Assert.That(Decapsulate(fromDecapsulationKey, bclCiphertext)).IsEquivalentTo(bclSharedSecret, CollectionOrdering.Matching);
			}
		}
	}

	// The seed form from a key with the seed and the expandedKey form from one without: CryptoBase imports what the platform writes and writes it back byte for byte, and the platform imports that to the same key.
	[Test]
	public async Task EachImportsTheEncodingsOfTheOther()
	{
		SkipUnlessSupported();

		using BclMLKem bcl = BclMLKem.GenerateKey(BclAlgorithm<T>());
		using BclMLKem bclWithoutSeed = BclMLKem.ImportDecapsulationKey(BclAlgorithm<T>(), bcl.ExportDecapsulationKey());
		byte[] subjectPublicKeyInfo = bcl.ExportSubjectPublicKeyInfo();
		byte[] pkcs8 = bcl.ExportPkcs8PrivateKey();
		byte[] expandedPkcs8 = bclWithoutSeed.ExportPkcs8PrivateKey();

		using T fromSubjectPublicKeyInfo = T.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo);
		using T fromPkcs8 = T.ImportPkcs8PrivateKey(pkcs8);
		using T fromExpandedPkcs8 = T.ImportPkcs8PrivateKey(expandedPkcs8);
		byte[] writtenSubjectPublicKeyInfo = ExportSubjectPublicKeyInfo(fromSubjectPublicKeyInfo);
		byte[] writtenPkcs8 = ExportPkcs8PrivateKey(fromPkcs8);
		byte[] writtenExpandedPkcs8 = ExportPkcs8PrivateKey(fromExpandedPkcs8);

		using BclMLKem bclFromSubjectPublicKeyInfo = BclMLKem.ImportSubjectPublicKeyInfo(writtenSubjectPublicKeyInfo);
		using BclMLKem bclFromPkcs8 = BclMLKem.ImportPkcs8PrivateKey(writtenPkcs8);
		using BclMLKem bclFromExpandedPkcs8 = BclMLKem.ImportPkcs8PrivateKey(writtenExpandedPkcs8);

		using (Assert.Multiple())
		{
			await Assert.That((fromPkcs8.HasPrivateSeed, fromExpandedPkcs8.HasPrivateSeed)).IsEqualTo((true, false));
			await Assert.That(writtenSubjectPublicKeyInfo).IsEquivalentTo(subjectPublicKeyInfo, CollectionOrdering.Matching);
			await Assert.That(writtenPkcs8).IsEquivalentTo(pkcs8, CollectionOrdering.Matching);
			await Assert.That(writtenExpandedPkcs8).IsEquivalentTo(expandedPkcs8, CollectionOrdering.Matching);
			await Assert.That(bclFromSubjectPublicKeyInfo.ExportEncapsulationKey()).IsEquivalentTo(bcl.ExportEncapsulationKey(), CollectionOrdering.Matching);
			await Assert.That(bclFromPkcs8.ExportPrivateSeed()).IsEquivalentTo(bcl.ExportPrivateSeed(), CollectionOrdering.Matching);
			await Assert.That(bclFromExpandedPkcs8.ExportDecapsulationKey()).IsEquivalentTo(bcl.ExportDecapsulationKey(), CollectionOrdering.Matching);
		}
	}

	private static void SkipUnlessSupported()
	{
		Skip.Unless(BclMLKem.IsSupported, "The platform does not support ML-KEM.");
	}
}
