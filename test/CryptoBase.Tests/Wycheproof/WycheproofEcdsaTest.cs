using CryptoBase.Abstractions.Signatures;
using CryptoBase.Signatures.Ecdsa;
using CryptoBase.Tests.EllipticCurves;
using System.Formats.Asn1;
using System.Numerics;
using static CryptoBase.Tests.Signatures.Ecdsa.EcdsaKnownAnswerTest;
using static CryptoBase.Tests.Signatures.Ecdsa.EcdsaTestUtils;
using static CryptoBase.Tests.TestUtils;

namespace CryptoBase.Tests.Wycheproof;

[GenerateGenericTest(typeof(EcdsaP256))]
[GenerateGenericTest(typeof(EcdsaP384))]
[GenerateGenericTest(typeof(EcdsaP521))]
internal sealed class WycheproofEcdsaTest<T> where T : class, IEcdsa<T>
{
	public static IEnumerable<EcdsaVerifyTestVector> DerVectors()
	{
		string curve = CurveOf<T>().Name;
		int[] hashes = curve switch
		{
			"secp256r1" => [256, 512],
			"secp384r1" => [256, 384, 512],
			"secp521r1" => [512],
			_ => throw new NotSupportedException(curve)
		};
		return hashes.SelectMany(hash => WycheproofVectors.Load<EcdsaVerifyTestGroup, EcdsaVerifyTestVector>($"ecdsa_{curve}_sha{hash}_test.json"));
	}

	public static IEnumerable<EcdhTestVector> PublicKeyVectors => WycheproofVectors.Load<EcdhTestVector>($"ecdh_{CurveOf<T>().Name}_test.json");

	[Test]
	public async Task AcceptableSubjectPublicKeyInfoFlagsArePinned()
	{
		// Each file's acceptable SubjectPublicKeyInfo vectors carry these flags and are all rejected.
		// A file with any other set fails, so that its vectors are decided anew.
		string[] keyEncodingFlags =
		[
			"InvalidAsn", "UnnamedCurve", "CompressedPoint", "CompressedPublic", "UnusedParam", "ModifiedCofactor", "ModifiedCurveParameter",
			"ModifiedGenerator", "NoCofactor", "WrongOrder"
		];
		IEnumerable<string> flags = PublicKeyVectors.Where(static vector => vector.Result is WycheproofResult.Acceptable).SelectMany(static vector => vector.Flags);

		await Assert.That(flags.Distinct()).IsEquivalentTo(keyEncodingFlags);
	}

	// The valid vectors with x(R) = r + n, which verification accepts only by comparing x(R) with r + n as well as with r.
	[Test]
	public async Task VectorsWithXAboveTheOrderVerify()
	{
		CurveCase curve = CurveOf<T>();
		ECReference reference = curve.Reference;
		BigInteger n = curve.Order;
		List<(EcdsaVerifyTestVector Vector, BigInteger R, BigInteger W)> candidates = [];

		foreach (EcdsaVerifyTestVector vector in DerVectors().Where(static vector => vector.Result is WycheproofResult.Valid))
		{
			AsnReader signature = new AsnReader(vector.Sig, AsnEncodingRules.DER).ReadSequence();
			BigInteger r = signature.ReadInteger();
			BigInteger s = signature.ReadInteger();

			if (r + n < reference.P)
			{
				candidates.Add((vector, r, BigInteger.ModPow(s, n - 2, n)));
			}
		}

		// u1·G + u2·Q for all the candidates at once.
		BigInteger[] u1 = [.. candidates.Select(c => new BigInteger(TruncatedHash(Hash(AlgorithmOf(c.Vector), c.Vector.Msg), curve), isUnsigned: true, isBigEndian: true) * c.W % n)];
		CurvePoint?[] points = reference.Add(reference.Multiply(reference.Generator, u1), reference.Multiply([.. candidates.Select(c => curve.DecodePoint(c.Vector.PublicKey))], [.. candidates.Select(c => c.R * c.W % n)]));
		bool found = false;

		using (Assert.Multiple())
		{
			foreach ((EcdsaVerifyTestVector vector, _, _) in candidates.Where((candidate, i) => points[i]?.X == candidate.R + n))
			{
				found = true;
				using T key = T.ImportPublicKey(vector.PublicKey);
				await Assert.That(key.Verify(AlgorithmOf(vector), vector.Msg, vector.Sig)).IsTrue().Because(vector.ToString());
			}

			await Assert.That(found).IsTrue();
		}
	}

	// Every group key is valid, and the files have no acceptable vectors.
	// The first verification with an instance goes without the table of its public key, and the later ones use it.
	[Test]
	[MethodDataSource(nameof(DerVectors))]
	public async Task Verification(EcdsaVerifyTestVector vector)
	{
		SignatureAlgorithm algorithm = AlgorithmOf(vector);
		using T key = T.ImportSubjectPublicKeyInfo(vector.PublicKeyDer);
		using T fromPublicKey = T.ImportPublicKey(vector.PublicKey);
		bool valid = vector.Result is WycheproofResult.Valid;

		using (Assert.Multiple())
		{
			await Assert.That(vector.Result).IsNotEqualTo(WycheproofResult.Acceptable);
			await Assert.That(ExportPublicKey(key)).IsEquivalentTo(vector.PublicKey, CollectionOrdering.Matching);
			await Assert.That(fromPublicKey.Verify(algorithm, vector.Msg, vector.Sig)).IsEqualTo(valid);

			for (int i = 0; i < 3; ++i)
			{
				await Assert.That(key.Verify(algorithm, vector.Msg, vector.Sig)).IsEqualTo(valid).Because($"verification {i}");
			}
		}
	}

	private static SignatureAlgorithm AlgorithmOf(EcdsaVerifyTestVector vector)
	{
		return vector.Sha switch
		{
			"SHA-256" => SignatureAlgorithm.EcdsaSha256,
			"SHA-384" => SignatureAlgorithm.EcdsaSha384,
			"SHA-512" => SignatureAlgorithm.EcdsaSha512,
			_ => throw new NotSupportedException(vector.Sha)
		};
	}

	[Test]
	[MethodDataSource(nameof(PublicKeyVectors))]
	public async Task SubjectPublicKeyInfo(EcdhTestVector vector)
	{
		if (vector.Result is WycheproofResult.Valid)
		{
			using T key = T.ImportSubjectPublicKeyInfo(vector.Public);
			await Assert.That(ExportSubjectPublicKeyInfo(key)).IsEquivalentTo(vector.Public, CollectionOrdering.Matching);
			return;
		}

		await Assert.That(() => T.ImportSubjectPublicKeyInfo(vector.Public)).Throws<ArgumentException>().WithParameterName("source");
	}
}
