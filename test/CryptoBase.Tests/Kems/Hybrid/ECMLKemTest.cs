using CryptoBase.Abstractions.Kems;
using CryptoBase.Abstractions.KeyAgreements;
using CryptoBase.Kems.Hybrid;
using CryptoBase.Kems.MLKem;
using CryptoBase.KeyAgreements.Ecdh;
using CryptoBase.Tests.EllipticCurves;
using CryptoBase.Tests.Kems.MLKem;
using CryptoBase.Tests.KeyAgreements;
using System.Numerics;
using System.Security.Cryptography;
using static CryptoBase.Tests.Kems.Hybrid.ECMLKemTestUtils;
using static CryptoBase.Tests.Kems.KemTestUtils;
using static CryptoBase.Tests.KeyAgreements.Ecdh.EcdhTestUtils;
using static CryptoBase.Tests.KeyAgreements.KeyAgreementTestUtils;
using static CryptoBase.Tests.TestUtils;

namespace CryptoBase.Tests.Kems.Hybrid;

[GenerateGenericTest(typeof(SecP256r1MLKem768), typeof(EcdhP256), typeof(MLKem768))]
[GenerateGenericTest(typeof(SecP384r1MLKem1024), typeof(EcdhP384), typeof(MLKem1024))]
public class ECMLKemTest<T, TEcdh, TMLKem> where T : class, IKem<T> where TEcdh : class, IKeyAgreement<TEcdh> where TMLKem : class, IKem<TMLKem>
{
	private const int Iterations = 4;

	[Test]
	public async Task KeysConcatenateTheirParts()
	{
		using T kem = T.GenerateKey();
		(byte[] privateKey, byte[] mlKemSeed) = Split(ExportPrivateSeed(kem), TEcdh.PrivateKeyLength);
		using TEcdh ecdh = TEcdh.ImportPrivateKey(privateKey);
		using TMLKem mlKem = TMLKem.ImportPrivateSeed(mlKemSeed);

		using (Assert.Multiple())
		{
			await Assert.That(ExportEncapsulationKey(kem)).IsEquivalentTo(Concat(ExportPublicKey(ecdh), ExportEncapsulationKey(mlKem)), CollectionOrdering.Matching);
			await Assert.That(ExportDecapsulationKey(kem)).IsEquivalentTo(Concat(privateKey, ExportDecapsulationKey(mlKem)), CollectionOrdering.Matching);
		}
	}

	[Test]
	public async Task EncapsulationConcatenatesItsParts()
	{
		CurveCase curve = CurveOf<TEcdh>();
		using T kem = T.GenerateKey();
		(byte[] publicKey, byte[] mlKemEncapsulationKey) = Split(ExportEncapsulationKey(kem), TEcdh.PublicKeyLength);
		using TEcdh staticKey = TEcdh.ImportPrivateKey(ExportPrivateSeed(kem).AsSpan(0, TEcdh.PrivateKeyLength));
		using TMLKem mlKem = TMLKem.ImportEncapsulationKey(mlKemEncapsulationKey);
		using TEcdh randomKey = TEcdh.GenerateKey();
		byte[][] ephemeralPrivateKeys = [curve.EncodeScalar(BigInteger.One), curve.EncodeScalar(curve.Order - 1), ExportPrivateKey(randomKey)];

		foreach (byte[] ephemeralPrivateKey in ephemeralPrivateKeys)
		{
			byte[] message = RandomNumberGenerator.GetBytes(32);
			(byte[] ciphertext, byte[] sharedSecret) = Encapsulate(kem, ephemeralPrivateKey, message);
			using TEcdh ephemeral = TEcdh.ImportPrivateKey(ephemeralPrivateKey);
			byte[] ephemeralPublicKey = ExportPublicKey(ephemeral);
			byte[] ecdhSecret = DeriveSharedSecret(ephemeral, publicKey);
			(byte[] mlKemCiphertext, byte[] mlKemSecret) = MLKemTestUtils.Encapsulate(mlKem, message);

			using (Assert.Multiple())
			{
				await Assert.That(ciphertext).IsEquivalentTo(Concat(ephemeralPublicKey, mlKemCiphertext), CollectionOrdering.Matching);
				await Assert.That(sharedSecret).IsEquivalentTo(Concat(ecdhSecret, mlKemSecret), CollectionOrdering.Matching);
				await Assert.That(DeriveSharedSecret(staticKey, ephemeralPublicKey)).IsEquivalentTo(ecdhSecret, CollectionOrdering.Matching);
				await Assert.That(Decapsulate(kem, ciphertext)).IsEquivalentTo(sharedSecret, CollectionOrdering.Matching);
			}
		}
	}

	[Test]
	public async Task EachDecapsulatesWhatThePartsEncapsulate()
	{
		for (int i = 0; i < Iterations; ++i)
		{
			using T kem = T.GenerateKey();
			using T fromDecapsulationKey = T.ImportDecapsulationKey(ExportDecapsulationKey(kem));
			(byte[] privateKey, byte[] mlKemSeed) = Split(ExportPrivateSeed(kem), TEcdh.PrivateKeyLength);
			using TEcdh staticKey = TEcdh.ImportPrivateKey(privateKey);
			using TMLKem mlKem = TMLKem.ImportPrivateSeed(mlKemSeed);

			(byte[] ciphertext, byte[] sharedSecret) = Encapsulate(kem);
			(byte[] ephemeralPublicKey, byte[] mlKemCiphertext) = Split(ciphertext, TEcdh.PublicKeyLength);

			using TEcdh ephemeral = TEcdh.GenerateKey();
			(byte[] partsMLKemCiphertext, byte[] partsMLKemSecret) = Encapsulate(mlKem);
			byte[] partsCiphertext = Concat(ExportPublicKey(ephemeral), partsMLKemCiphertext);
			byte[] partsSharedSecret = Concat(DeriveSharedSecret(ephemeral, ExportPublicKey(staticKey)), partsMLKemSecret);

			using (Assert.Multiple())
			{
				await Assert.That(sharedSecret).IsEquivalentTo(Concat(DeriveSharedSecret(staticKey, ephemeralPublicKey), Decapsulate(mlKem, mlKemCiphertext)), CollectionOrdering.Matching);
				await Assert.That(Decapsulate(kem, partsCiphertext)).IsEquivalentTo(partsSharedSecret, CollectionOrdering.Matching);
				await Assert.That(Decapsulate(fromDecapsulationKey, partsCiphertext)).IsEquivalentTo(partsSharedSecret, CollectionOrdering.Matching);
			}
		}
	}

	[Test]
	public async Task PrivateKeysOutsideTheRangeThrow()
	{
		CurveCase curve = CurveOf<TEcdh>();
		using T kem = T.GenerateKey();
		byte[] mlKemSeed = ExportPrivateSeed(kem).AsSpan(TEcdh.PrivateKeyLength).ToArray();
		byte[] mlKemDecapsulationKey = ExportDecapsulationKey(kem).AsSpan(TEcdh.PrivateKeyLength).ToArray();
		byte[][] invalid = [curve.EncodeScalar(BigInteger.Zero), curve.EncodeScalar(curve.Order), Enumerable.Repeat((byte)0xFF, TEcdh.PrivateKeyLength).ToArray()];
		CurvePoint g = curve.Reference.Generator;

		using (Assert.Multiple())
		{
			foreach (byte[] privateKey in invalid)
			{
				await Assert.That(() => T.ImportPrivateSeed(Concat(privateKey, mlKemSeed))).Throws<ArgumentException>().WithParameterName("source");
				await Assert.That(() => T.ImportDecapsulationKey(Concat(privateKey, mlKemDecapsulationKey))).Throws<ArgumentException>().WithParameterName("source");
			}

			foreach ((BigInteger d, CurvePoint q) in ((BigInteger, CurvePoint)[])[(BigInteger.One, g), (curve.Order - 1, g with { Y = curve.Reference.P - g.Y })])
			{
				byte[] privateKey = curve.EncodeScalar(d);
				using T fromSeed = T.ImportPrivateSeed(Concat(privateKey, mlKemSeed));
				using T fromDecapsulationKey = T.ImportDecapsulationKey(Concat(privateKey, mlKemDecapsulationKey));

				await Assert.That(ExportEncapsulationKey(fromSeed).AsMemory(0, TEcdh.PublicKeyLength)).IsEquivalentTo(curve.EncodePoint(q), CollectionOrdering.Matching);
				await Assert.That(ExportEncapsulationKey(fromDecapsulationKey)).IsEquivalentTo(ExportEncapsulationKey(fromSeed), CollectionOrdering.Matching);
			}

			foreach (byte filler in (byte[])[0x00, 0xFF])
			{
				byte[] seed = Concat(curve.EncodeScalar(BigInteger.One), Enumerable.Repeat(filler, TMLKem.PrivateSeedLength).ToArray());
				using T fromSeed = T.ImportPrivateSeed(seed);

				await Assert.That(ExportPrivateSeed(fromSeed)).IsEquivalentTo(seed, CollectionOrdering.Matching);
			}
		}
	}

	[Test]
	public async Task InvalidMLKemDecapsulationKeysThrow()
	{
		using T kem = T.GenerateKey();
		(byte[] privateKey, byte[] mlKemDecapsulationKey) = Split(ExportDecapsulationKey(kem), TEcdh.PrivateKeyLength);
		int secretLength = TMLKem.EncapsulationKeyLength - 32;
		int hashOffset = secretLength + TMLKem.EncapsulationKeyLength;
		byte[][] invalid = [Flip(mlKemDecapsulationKey, hashOffset), WithLargeCoefficient(mlKemDecapsulationKey, 0), WithLargeCoefficient(mlKemDecapsulationKey, secretLength)];

		using (Assert.Multiple())
		{
			foreach (byte[] mlKemPart in invalid)
			{
				await Assert.That(() => TMLKem.ImportDecapsulationKey(mlKemPart)).Throws<ArgumentException>();
				await Assert.That(() => T.ImportDecapsulationKey(Concat(privateKey, mlKemPart))).Throws<ArgumentException>().WithParameterName("source");
			}
		}
	}

	[Test]
	public async Task InvalidEncapsulationKeysThrow()
	{
		using T kem = T.GenerateKey();
		(byte[] publicKey, byte[] mlKemEncapsulationKey) = Split(ExportEncapsulationKey(kem), TEcdh.PublicKeyLength);
		byte[] invalidMLKemPart = WithLargeCoefficient(mlKemEncapsulationKey, 0);

		using (Assert.Multiple())
		{
			foreach (byte[] invalidPublicKey in KeyAgreementChecks.Of<TEcdh>().InvalidPublicKeys)
			{
				await Assert.That(() => T.ImportEncapsulationKey(Concat(invalidPublicKey, mlKemEncapsulationKey))).Throws<ArgumentException>().WithParameterName("source");
			}

			await Assert.That(() => TMLKem.ImportEncapsulationKey(invalidMLKemPart)).Throws<ArgumentException>();
			await Assert.That(() => T.ImportEncapsulationKey(Concat(publicKey, invalidMLKemPart))).Throws<ArgumentException>().WithParameterName("source");
		}
	}

	[Test]
	public async Task TamperingTheMLKemCiphertextKeepsTheEcdhPart()
	{
		using T kem = T.GenerateKey();
		using TMLKem mlKem = TMLKem.ImportPrivateSeed(ExportPrivateSeed(kem).AsSpan(TEcdh.PrivateKeyLength));
		(byte[] ciphertext, byte[] sharedSecret) = Encapsulate(kem);
		(byte[] ecdhSecret, byte[] mlKemSecret) = Split(sharedSecret, TEcdh.SharedSecretLength);

		foreach (int index in (int[])[TEcdh.PublicKeyLength, TEcdh.PublicKeyLength + 1, (TEcdh.PublicKeyLength + T.CiphertextLength) / 2, T.CiphertextLength - 1])
		{
			byte[] tampered = Flip(ciphertext, index);
			(byte[] tamperedEcdhSecret, byte[] tamperedMLKemSecret) = Split(Decapsulate(kem, tampered), TEcdh.SharedSecretLength);

			using (Assert.Multiple())
			{
				await Assert.That(tamperedEcdhSecret).IsEquivalentTo(ecdhSecret, CollectionOrdering.Matching).Because($"byte {index}");
				await Assert.That(tamperedMLKemSecret).IsNotEquivalentTo(mlKemSecret, CollectionOrdering.Matching).Because($"byte {index}");
				await Assert.That(tamperedMLKemSecret).IsEquivalentTo(Decapsulate(mlKem, tampered.AsSpan(TEcdh.PublicKeyLength)), CollectionOrdering.Matching).Because($"byte {index}");
			}
		}
	}

	[Test]
	public async Task NegatingTheEphemeralPublicKeyKeepsTheSharedSecret()
	{
		CurveCase curve = CurveOf<TEcdh>();

		for (int i = 0; i < Iterations; ++i)
		{
			using T kem = T.GenerateKey();
			(byte[] ciphertext, byte[] sharedSecret) = Encapsulate(kem);
			(byte[] ephemeralPublicKey, byte[] mlKemCiphertext) = Split(ciphertext, TEcdh.PublicKeyLength);
			BigInteger y = curve.DecodePoint(ephemeralPublicKey).Y;
			byte[] negated = [.. ephemeralPublicKey.AsSpan(0, 1 + curve.FieldLength), .. curve.EncodeCoordinate(curve.Reference.P - y)];
			byte[] altered = Concat(negated, mlKemCiphertext);

			using (Assert.Multiple())
			{
				await Assert.That(altered).IsNotEquivalentTo(ciphertext, CollectionOrdering.Matching);
				await Assert.That(Decapsulate(kem, altered)).IsEquivalentTo(sharedSecret, CollectionOrdering.Matching);
			}
		}
	}
}

public class ECMLKemTest
{
	[Test]
	public async Task LengthsAreFixed()
	{
		using (Assert.Multiple())
		{
			await Assert.That((SecP256r1MLKem768.EncapsulationKeyLength, SecP256r1MLKem768.CiphertextLength, SecP256r1MLKem768.SharedSecretLength, SecP256r1MLKem768.PrivateSeedLength, SecP256r1MLKem768.DecapsulationKeyLength)).IsEqualTo((1249, 1153, 64, 96, 2432));
			await Assert.That((SecP384r1MLKem1024.EncapsulationKeyLength, SecP384r1MLKem1024.CiphertextLength, SecP384r1MLKem1024.SharedSecretLength, SecP384r1MLKem1024.PrivateSeedLength, SecP384r1MLKem1024.DecapsulationKeyLength)).IsEqualTo((1665, 1665, 80, 112, 3216));
		}
	}
}
