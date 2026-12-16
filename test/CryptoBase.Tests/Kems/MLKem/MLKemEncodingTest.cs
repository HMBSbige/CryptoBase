using CryptoBase.Abstractions;
using CryptoBase.Abstractions.Kems;
using CryptoBase.Kems.MLKem;
using static CryptoBase.Tests.Kems.KemTestUtils;
using static CryptoBase.Tests.Kems.MLKem.MLKemTestUtils;
using static CryptoBase.Tests.KeyInfoTestUtils;
using static CryptoBase.Tests.TestUtils;

namespace CryptoBase.Tests.Kems.MLKem;

// The DER encodings of RFC 9935; DerKeyContractTest checks the contract and the envelopes of RFC 5958 and RFC 5280 for every type, KemContractTest the raw keys, and MLKemBclTest the encodings against the platform.
[GenerateGenericTest(typeof(MLKem512), typeof(MLKem512Parameters))]
[GenerateGenericTest(typeof(MLKem768), typeof(MLKem768Parameters))]
[GenerateGenericTest(typeof(MLKem1024), typeof(MLKem1024Parameters))]
internal sealed class MLKemEncodingTest<T, TParameters> where T : class, IKem<T>, IDerKey<T> where TParameters : struct, IMLKemParameters
{
	// id-alg-ml-kem-512, -768 or -1024 (2.16.840.1.101.3.4.4.1 to 3) with absent parameters, in DER.
	private static byte[] AlgorithmIdentifier => [0x30, 0x0B, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, (byte)(Rank - 1)];

	private static string ExampleFile => $"rfc9935-mlkem{256 * Rank}.pem";

	private static int Rank => MLKemTestUtils.Rank<T>();

	// Each private key form gives the key pair of the seed 000102...3e3f, and the export takes the seed form when there is a seed (RFC 9935, Appendix C).
	[Test]
	public async Task ImportsAndExportsTheExamplesOfRfc9935()
	{
		byte[][] blocks = ReadExamples(ExampleFile);
		await Assert.That(blocks.Length).IsEqualTo(4);
		(byte[] seedForm, byte[] expandedForm, byte[] bothForm, byte[] subjectPublicKeyInfo) = (blocks[0], blocks[1], blocks[2], blocks[3]);
		byte[] seed = [.. Enumerable.Range(0, T.PrivateSeedLength).Select(static value => (byte)value)];

		using T fromSeed = T.ImportPrivateSeed(seed);
		using T fromSeedForm = T.ImportPkcs8PrivateKey(seedForm);
		using T fromExpandedForm = T.ImportPkcs8PrivateKey(expandedForm);
		using T fromBothForm = T.ImportPkcs8PrivateKey(bothForm);
		using T fromSubjectPublicKeyInfo = T.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo);
		byte[] decapsulationKey = ExportDecapsulationKey(fromSeed);

		using (Assert.Multiple())
		{
			await Assert.That((fromSeedForm.HasPrivateSeed, fromExpandedForm.HasPrivateSeed, fromBothForm.HasPrivateSeed)).IsEqualTo((true, false, true));
			await Assert.That((fromSubjectPublicKeyInfo.HasPrivateSeed, fromSubjectPublicKeyInfo.HasDecapsulationKey)).IsEqualTo((false, false));
			await Assert.That(ExportPrivateSeed(fromSeedForm)).IsEquivalentTo(seed, CollectionOrdering.Matching);
			await Assert.That(ExportPrivateSeed(fromBothForm)).IsEquivalentTo(seed, CollectionOrdering.Matching);

			foreach (T key in (T[])[fromSeedForm, fromExpandedForm, fromBothForm])
			{
				await Assert.That(ExportDecapsulationKey(key)).IsEquivalentTo(decapsulationKey, CollectionOrdering.Matching);
			}

			await Assert.That(ExportPkcs8PrivateKey(fromSeed)).IsEquivalentTo(seedForm, CollectionOrdering.Matching);
			await Assert.That(ExportPkcs8PrivateKey(fromSeedForm)).IsEquivalentTo(seedForm, CollectionOrdering.Matching);
			await Assert.That(ExportPkcs8PrivateKey(fromBothForm)).IsEquivalentTo(seedForm, CollectionOrdering.Matching);
			await Assert.That(ExportPkcs8PrivateKey(fromExpandedForm)).IsEquivalentTo(expandedForm, CollectionOrdering.Matching);

			foreach (T key in (T[])[fromSeed, fromExpandedForm, fromSubjectPublicKeyInfo])
			{
				await Assert.That(ExportSubjectPublicKeyInfo(key)).IsEquivalentTo(subjectPublicKeyInfo, CollectionOrdering.Matching);
			}

			(byte[] ciphertext, byte[] sharedSecret) = Encapsulate(fromSubjectPublicKeyInfo);
			await Assert.That(Decapsulate(fromSeedForm, ciphertext)).IsEquivalentTo(sharedSecret, CollectionOrdering.Matching);
			await Assert.That(Decapsulate(fromExpandedForm, ciphertext)).IsEquivalentTo(sharedSecret, CollectionOrdering.Matching);
			await Assert.That(Decapsulate(fromBothForm, ciphertext)).IsEquivalentTo(sharedSecret, CollectionOrdering.Matching);
		}
	}

	// A failed PKCS #8 import keeps nothing.
	// ReachesKey marks the encodings that pass the envelope, the CHOICE and its lengths, so that the key is expanded or decoded before the import fails.
	[Test]
	public async Task RejectsMalformedOrInconsistentEncodings()
	{
		using T generated = T.GenerateKey();
		using T other = T.GenerateKey();
		byte[] seed = ExportPrivateSeed(generated);
		byte[] decapsulationKey = ExportDecapsulationKey(generated);
		byte[] encapsulationKey = ExportEncapsulationKey(generated);

		(string Case, byte[] Encoding, bool ReachesKey)[] privateKeys =
		[
			// The seed and the expanded key must agree in full, z included (RFC 9935, Sec. 8), as must the public key.
			("the seed of another key beside expandedKey", Pkcs8(BothChoice(ExportPrivateSeed(other), decapsulationKey)), true),
			("expandedKey with a changed ŝ beside the seed", Pkcs8(BothChoice(seed, Flip(decapsulationKey, 40))), true),
			("expandedKey with a changed z beside the seed", Pkcs8(BothChoice(seed, Flip(decapsulationKey, decapsulationKey.Length - 1))), true),
			("the publicKey of another key", Pkcs8(SeedChoice(seed), ExportEncapsulationKey(other)), true),
			("a changed publicKey", Pkcs8(ExpandedKeyChoice(decapsulationKey), Flip(encapsulationKey, 100)), true),
			// An expanded key that fails the hash check of FIPS 203, Sec. 7.3, or the pairwise consistency test.
			("expandedKey with a changed H(ek)", Pkcs8(ExpandedKeyChoice(Flip(decapsulationKey, T.DecapsulationKeyLength - 64))), true),
			("expandedKey with another ŝ", Pkcs8(ExpandedKeyChoice(WithAnotherSecretVector(decapsulationKey))), true),
			// Each part must have its length.
			("a short seed", Pkcs8(SeedChoice(seed.AsSpan(1).ToArray())), false),
			("a long expandedKey", Pkcs8(ExpandedKeyChoice([.. decapsulationKey, 0])), false),
			("both with a short expandedKey", Pkcs8(BothChoice(seed, decapsulationKey.AsSpan(1).ToArray())), false),
			("both with a long seed", Pkcs8(BothChoice([.. seed, 0], decapsulationKey)), false)
		];

		(string Case, byte[] Encoding)[] subjectPublicKeyInfos =
		[
			("a short encapsulation key", SubjectPublicKeyInfo(AlgorithmIdentifier, encapsulationKey.AsSpan(1).ToArray())),
			("a long encapsulation key", SubjectPublicKeyInfo(AlgorithmIdentifier, [.. encapsulationKey, 0])),
			// The modulus check of FIPS 203, Sec. 7.2.
			("an unreduced coefficient", SubjectPublicKeyInfo(AlgorithmIdentifier, WithUnreducedCoefficient(encapsulationKey, 0)))
		];

		using (Assert.Multiple())
		{
			foreach ((string label, byte[] encoding, bool reachesKey) in privateKeys)
			{
				List<short[]> arrays = [];
				(bool thrown, Dictionary<string, int> contents) = ImportPkcs8Into<TParameters>(encoding, arrays);

				await Assert.That(() => T.ImportPkcs8PrivateKey(encoding)).Throws<ArgumentException>().WithParameterName("source").Because(label);
				await Assert.That(thrown).IsTrue().Because(label);
				await Assert.That(contents.Values).All(static count => count is 0).Because(label);
				await Assert.That(arrays.Count is not 0).IsEqualTo(reachesKey).Because(label);
				await Assert.That(arrays).All(static array => !array.AsSpan().ContainsAnyExcept((short)0)).Because(label);
			}

			foreach ((string label, byte[] encoding) in subjectPublicKeyInfos)
			{
				await Assert.That(() => T.ImportSubjectPublicKeyInfo(encoding)).Throws<ArgumentException>().WithParameterName("source").Because(label);
			}
		}

		static byte[] Pkcs8(byte[] privateKey, byte[]? publicKey = null)
		{
			return OneAsymmetricKey(AlgorithmIdentifier, privateKey, publicKey);
		}
	}
}

internal sealed class MLKemEncodingTest
{
	// The four bad ML-KEM-512 keys of RFC 9935, Appendix C.4.1.
	// The second changes s_0 and keeps H(ek), which only the pairwise consistency test finds.
	[Test]
	public async Task InconsistentKeysOfRfc9935()
	{
		byte[][] keys = ReadExamples("rfc9935-mlkem512-inconsistent.pem");

		using (Assert.Multiple())
		{
			await Assert.That(keys.Length).IsEqualTo(4);

			for (int i = 0; i < keys.Length; ++i)
			{
				byte[] key = keys[i];
				await Assert.That(() => MLKem512.ImportPkcs8PrivateKey(key)).Throws<ArgumentException>().WithParameterName("source").Because($"example {i + 1}");
			}
		}
	}
}
