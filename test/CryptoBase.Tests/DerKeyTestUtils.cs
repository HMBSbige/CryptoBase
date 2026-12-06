using CryptoBase.Abstractions;
using CryptoBase.Abstractions.Kems;
using CryptoBase.Abstractions.KeyAgreements;
using CryptoBase.Abstractions.Signatures;
using CryptoBase.Kems.MLKem;
using CryptoBase.KeyAgreements.Ecdh;
using CryptoBase.KeyAgreements.Xdh;
using CryptoBase.Rsa;
using CryptoBase.Signatures.Ecdsa;
using CryptoBase.Signatures.EdDsa;
using CryptoBase.Signatures.MLDsa;
using CryptoBase.SM2;
using CryptoBase.Tests.Signatures;
using static CryptoBase.Tests.Kems.KemTestUtils;
using static CryptoBase.Tests.KeyInfoTestUtils;
using static CryptoBase.Tests.Signatures.MLDsa.MLDsaTestUtils;
using static CryptoBase.Tests.TestUtils;

namespace CryptoBase.Tests;

internal static class DerKeyTestUtils
{
	// Each type creates a key of every private key form that its PKCS #8 export writes: ML-DSA and ML-KEM write a key without its seed in the expandedKey form.
	private static readonly KeyType[] KeyTypes =
	[
		Signature<MLDsa44>(MLDsaWithoutSeed<MLDsa44>),
		Signature<MLDsa65>(MLDsaWithoutSeed<MLDsa65>),
		Signature<MLDsa87>(MLDsaWithoutSeed<MLDsa87>),
		Signature<EcdsaP256>(),
		Signature<EcdsaP384>(),
		Signature<EcdsaP521>(),
		Signature<Ed25519>(),
		Signature<Ed448>(),
		Signature<RsaKey>(),
		Signature<SM2Key>(),
		KeyAgreement<EcdhP256>(),
		KeyAgreement<EcdhP384>(),
		KeyAgreement<EcdhP521>(),
		KeyAgreement<EcdhSM2>(),
		KeyAgreement<X25519>(),
		KeyAgreement<X448>(),
		Encapsulation<MLKem512>(),
		Encapsulation<MLKem768>(),
		Encapsulation<MLKem1024>()
	];

	// A key of T in each private key form of T, disposed once the loop moves past it.
	public static IEnumerable<T> KeysOfEachForm<T>() where T : class, IDerKey<T>
	{
		foreach (Func<IDerKey> create in KeyTypeOf<T>().PrivateKeyForms)
		{
			using T key = (T)create();
			yield return key;
		}
	}

	// A key of T in its first private key form.
	public static T CreateKey<T>() where T : class, IDerKey<T>
	{
		return (T)KeyTypeOf<T>().PrivateKeyForms[0]();
	}

	// One key of every other type whose SubjectPublicKeyInfo names another algorithm than key does; ECDH and ECDSA or SM2 on one curve share their encodings.
	public static IEnumerable<IDerKey> KeysOfOtherAlgorithms<T>(T key) where T : class, IDerKey<T>
	{
		byte[] algorithm = ReadSubjectPublicKeyInfo(ExportSubjectPublicKeyInfo(key)).AlgorithmIdentifier;

		foreach (KeyType type in KeyTypes)
		{
			if (type.Type == typeof(T))
			{
				continue;
			}

			IDerKey other = type.PrivateKeyForms[0]();

			if (ReadSubjectPublicKeyInfo(ExportSubjectPublicKeyInfo(other)).AlgorithmIdentifier.AsSpan().SequenceEqual(algorithm))
			{
				other.Dispose();
				continue;
			}

			yield return other;
		}
	}

	private static KeyType KeyTypeOf<T>() where T : class, IDerKey<T>
	{
		return KeyTypes.FirstOrDefault(static type => type.Type == typeof(T)) ?? throw new NotSupportedException(typeof(T).Name);
	}

	private static KeyType Signature<T>(params Func<IDerKey>[] otherForms) where T : class, ISignatureKey<T>
	{
		return new KeyType(typeof(T), [SignatureTestUtils.GenerateKey<T>, .. otherForms]);
	}

	private static KeyType KeyAgreement<T>() where T : class, IKeyAgreement<T>
	{
		return new KeyType(typeof(T), [static () => T.GenerateKey()]);
	}

	private static KeyType Encapsulation<T>() where T : class, IKem<T>, IDerKey<T>
	{
		return new KeyType(typeof(T), [static () => T.GenerateKey(), MLKemWithoutSeed<T>]);
	}

	private static T MLDsaWithoutSeed<T>() where T : class, IMLDsa<T>
	{
		using T generated = T.GenerateKey();
		return T.ImportPrivateKey(ExportPrivateKey(generated));
	}

	private static T MLKemWithoutSeed<T>() where T : class, IKem<T>
	{
		using T generated = T.GenerateKey();
		return T.ImportDecapsulationKey(ExportDecapsulationKey(generated));
	}

	public sealed record KeyType(Type Type, Func<IDerKey>[] PrivateKeyForms);
}
