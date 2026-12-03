using CryptoBase.Abstractions.KeyAgreements;
using CryptoBase.KeyAgreements.Ecdh;
using CryptoBase.Signatures.Ecdsa;
using CryptoBase.SM2;
using CryptoBase.Tests.EllipticCurves;
using static CryptoBase.Tests.KeyAgreements.Ecdh.EcdhTestUtils;
using static CryptoBase.Tests.KeyAgreements.KeyAgreementTestUtils;
using static CryptoBase.Tests.Signatures.Ecdsa.EcdsaTestUtils;
using static CryptoBase.Tests.TestUtils;

namespace CryptoBase.Tests.KeyAgreements.Ecdh;

// The encodings of RFC 5480 and RFC 5915, which ECDH keys share with ECDSA and SM2 keys; DerKeyContractTest checks the round trips, lengths, buffers and the RFC 5958 and RFC 5280 envelopes.
[GenerateGenericTest(typeof(EcdhP256))]
[GenerateGenericTest(typeof(EcdhP384))]
[GenerateGenericTest(typeof(EcdhP521))]
[GenerateGenericTest(typeof(EcdhSM2))]
internal sealed class EcdhEncodingTest<T> where T : class, IKeyAgreement<T>
{
	// id-ecDH of RFC 5480, which restricts a key to ECDH but which the platforms do not take.
	private const string ECDHOid = "1.3.132.1.12";

	// id-ecPublicKey with the named curve, the public key uncompressed, and an ECPrivateKey with the curve and the public key.
	[Test]
	public async Task ExportsTheEncodingsOfRfc5480AndRfc5915()
	{
		string curveOid = CurveOf<T>().Parameters.Oid;
		using T key = T.GenerateKey();
		byte[] d = ExportPrivateKey(key);
		byte[] q = ExportPublicKey(key);

		using (Assert.Multiple())
		{
			await Assert.That(ExportSubjectPublicKeyInfo(key)).IsEquivalentTo(KeyInfoTestUtils.SubjectPublicKeyInfo(AlgorithmIdentifier(curveOid), q), CollectionOrdering.Matching);
			await Assert.That(ExportPkcs8PrivateKey(key)).IsEquivalentTo(Pkcs8(curveOid, ECPrivateKey(1, d, curveOid, q)), CollectionOrdering.Matching);
		}
	}

	// ECKey, which ECDSA and SM2 keys share, parses the ECPrivateKey; these types cover all its curves.
	[Test]
	public async Task Pkcs8ImportAcceptsOptionalPartsThatMatch()
	{
		string curveOid = CurveOf<T>().Parameters.Oid;
		using T key = T.GenerateKey();
		byte[] expected = ExportPkcs8PrivateKey(key);

		using (Assert.Multiple())
		{
			foreach (byte[] encoding in Pkcs8EncodingsWithOptionalParts(curveOid, ExportPrivateKey(key), ExportPublicKey(key)))
			{
				using T imported = T.ImportPkcs8PrivateKey(encoding);
				await Assert.That(ExportPkcs8PrivateKey(imported)).IsEquivalentTo(expected, CollectionOrdering.Matching).Because(Convert.ToHexString(encoding));
			}
		}
	}

	[Test]
	public async Task Pkcs8ImportRejectsInvalidOrInconsistentKeys()
	{
		CurveCase curve = CurveOf<T>();
		using T key = T.GenerateKey();
		using T other = T.GenerateKey();
		byte[] d = ExportPrivateKey(key);
		byte[] q = ExportPublicKey(key);
		string curveOid = curve.Parameters.Oid;
		byte[] ecDH = KeyInfoTestUtils.PrivateKeyInfo(0, Sequence(Oid(ECDHOid), Oid(curveOid)), ECPrivateKey(1, d, curveOid, q));
		byte[][] invalid = [.. InvalidPkcs8Encodings(curve, d, q, ExportPublicKey(other)), ecDH];

		using (Assert.Multiple())
		{
			for (int i = 0; i < invalid.Length; ++i)
			{
				byte[] encoding = invalid[i];
				await Assert.That(() => T.ImportPkcs8PrivateKey(encoding)).Throws<ArgumentException>().WithParameterName("source").Because($"case {i}");
			}
		}
	}

	[Test]
	public async Task SubjectPublicKeyInfoImportRejectsOtherEncodings()
	{
		CurveCase curve = CurveOf<T>();
		string curveOid = curve.Parameters.Oid;
		string otherCurveOid = CurveCase.All().First(candidate => candidate.Name != curve.Name).Parameters.Oid;
		using T key = T.GenerateKey();
		byte[] q = ExportPublicKey(key);
		byte[] compressedQ = [(byte)(2 + (q[^1] & 1)), .. q.AsSpan(1, curve.FieldLength)];
		byte[] hybridQ = [(byte)(6 + (q[^1] & 1)), .. q.AsSpan(1)];
		byte[] algorithmIdentifier = AlgorithmIdentifier(curveOid);
		byte[] bitString = Tlv(0x03, [0, .. q]);

		byte[][] invalid =
		[
			// Another curve, id-ecDH, no parameters, and NULL parameters.
			KeyInfoTestUtils.SubjectPublicKeyInfo(AlgorithmIdentifier(otherCurveOid), q), Sequence(Sequence(Oid(ECDHOid), Oid(curveOid)), bitString),
			Sequence(Sequence(Oid(ECPublicKeyOid)), bitString), Sequence(Sequence(Oid(ECPublicKeyOid), [0x05, 0x00]), bitString),
			// The compressed and hybrid encodings, the point at infinity, a point off the curve, and points of the wrong length.
			KeyInfoTestUtils.SubjectPublicKeyInfo(algorithmIdentifier, compressedQ), KeyInfoTestUtils.SubjectPublicKeyInfo(algorithmIdentifier, hybridQ), KeyInfoTestUtils.SubjectPublicKeyInfo(algorithmIdentifier, [0]),
			KeyInfoTestUtils.SubjectPublicKeyInfo(algorithmIdentifier, [.. q.AsSpan(0, q.Length - 1), (byte)(q[^1] ^ 1)]), KeyInfoTestUtils.SubjectPublicKeyInfo(algorithmIdentifier, q.AsSpan(0, q.Length - 1).ToArray()),
			KeyInfoTestUtils.SubjectPublicKeyInfo(algorithmIdentifier, [.. q, 0]), KeyInfoTestUtils.SubjectPublicKeyInfo(algorithmIdentifier, []),
			// A long-form length where the short form fits.
			Sequence(LongForm(0x30, algorithmIdentifier.AsSpan(2).ToArray()), bitString)
		];

		using (Assert.Multiple())
		{
			for (int i = 0; i < invalid.Length; ++i)
			{
				byte[] encoding = invalid[i];
				await Assert.That(() => T.ImportSubjectPublicKeyInfo(encoding)).Throws<ArgumentException>().WithParameterName("source").Because($"case {i}");
			}
		}
	}
}

public class EcdhEncodingTest
{
	// ECDH, ECDSA and SM2 keys take the same encodings, so a key moves between them unchanged.
	[Test]
	public async Task EncodingsMoveBetweenKeyTypes()
	{
		using EcdhP256 p256 = EcdhP256.GenerateKey();
		using EcdhSM2 sm2 = EcdhSM2.GenerateKey();
		byte[] p256Pkcs8 = ExportPkcs8PrivateKey(p256);
		byte[] sm2Pkcs8 = ExportPkcs8PrivateKey(sm2);
		using EcdsaP256 ecdsa = EcdsaP256.ImportPkcs8PrivateKey(p256Pkcs8);
		using SM2Key sm2Key = SM2Key.ImportPkcs8PrivateKey(sm2Pkcs8);

		using (Assert.Multiple())
		{
			await Assert.That(ExportPkcs8PrivateKey(ecdsa)).IsEquivalentTo(p256Pkcs8, CollectionOrdering.Matching);
			await Assert.That(ExportSubjectPublicKeyInfo(ecdsa)).IsEquivalentTo(ExportSubjectPublicKeyInfo(p256), CollectionOrdering.Matching);
			await Assert.That(ExportPkcs8PrivateKey(sm2Key)).IsEquivalentTo(sm2Pkcs8, CollectionOrdering.Matching);
			await Assert.That(ExportSubjectPublicKeyInfo(sm2Key)).IsEquivalentTo(ExportSubjectPublicKeyInfo(sm2), CollectionOrdering.Matching);
		}
	}

	// SM2 signatures need 1 + d to be invertible, so SM2Key rejects d = n − 1, which ECDH over the SM2 curve takes.
	[Test]
	public async Task SM2KeysRejectTheLastPrivateKeyThatEcdhTakes()
	{
		CurveCase curve = CurveOf<EcdhSM2>();
		using EcdhSM2 key = EcdhSM2.ImportPrivateKey(curve.EncodeScalar(curve.Order - 1));
		byte[] pkcs8 = ExportPkcs8PrivateKey(key);
		using EcdhSM2 imported = EcdhSM2.ImportPkcs8PrivateKey(pkcs8);

		using (Assert.Multiple())
		{
			await Assert.That(ExportPkcs8PrivateKey(imported)).IsEquivalentTo(pkcs8, CollectionOrdering.Matching);
			await Assert.That(() => SM2Key.ImportPkcs8PrivateKey(pkcs8)).Throws<ArgumentException>().WithParameterName("source");
		}
	}
}
