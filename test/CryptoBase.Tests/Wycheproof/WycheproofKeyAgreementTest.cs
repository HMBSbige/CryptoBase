using CryptoBase.Abstractions.KeyAgreements;
using CryptoBase.KeyAgreements.Ecdh;
using CryptoBase.KeyAgreements.Xdh;
using CryptoBase.Tests.EllipticCurves;
using static CryptoBase.Tests.KeyAgreements.KeyAgreementTestUtils;
using static CryptoBase.Tests.TestUtils;

namespace CryptoBase.Tests.Wycheproof;

public class WycheproofKeyAgreementTest
{
	[Test]
	[WycheproofVectors<EcdhEcpointTestVector>("ecdh_secp256r1_ecpoint_test.json")]
	public Task EcdhP256(EcdhEcpointTestVector vector)
	{
		return VerifyEcdh<EcdhP256>(vector);
	}

	[Test]
	[WycheproofVectors<EcdhEcpointTestVector>("ecdh_secp384r1_ecpoint_test.json")]
	public Task EcdhP384(EcdhEcpointTestVector vector)
	{
		return VerifyEcdh<EcdhP384>(vector);
	}

	[Test]
	[WycheproofVectors<EcdhEcpointTestVector>("ecdh_secp521r1_ecpoint_test.json")]
	public Task EcdhP521(EcdhEcpointTestVector vector)
	{
		return VerifyEcdh<EcdhP521>(vector);
	}

	[Test]
	[WycheproofVectors<EcdhTestVector>("ecdh_secp256r1_test.json")]
	public Task EcdhP256Der(EcdhTestVector vector)
	{
		return VerifyEcdhDer<EcdhP256>(vector);
	}

	[Test]
	[WycheproofVectors<EcdhTestVector>("ecdh_secp384r1_test.json")]
	public Task EcdhP384Der(EcdhTestVector vector)
	{
		return VerifyEcdhDer<EcdhP384>(vector);
	}

	[Test]
	[WycheproofVectors<EcdhTestVector>("ecdh_secp521r1_test.json")]
	public Task EcdhP521Der(EcdhTestVector vector)
	{
		return VerifyEcdhDer<EcdhP521>(vector);
	}

	[Test]
	[WycheproofVectors<XdhTestVector>("x25519_test.json")]
	public Task X25519(XdhTestVector vector)
	{
		return VerifyXdh<X25519>(vector);
	}

	[Test]
	[WycheproofVectors<XdhTestVector>("x448_test.json")]
	public Task X448(XdhTestVector vector)
	{
		return VerifyXdh<X448>(vector);
	}

	[Test]
	[WycheproofVectors<XdhTestVector>("x25519_asn_test.json")]
	public Task X25519Der(XdhTestVector vector)
	{
		return VerifyXdhDer<X25519>(vector);
	}

	[Test]
	[WycheproofVectors<XdhTestVector>("x448_asn_test.json")]
	public Task X448Der(XdhTestVector vector)
	{
		return VerifyXdhDer<X448>(vector);
	}

	// Every vector, valid or acceptable, gives its shared secret, twist points and non-canonical u-coordinates included.
	// The ZeroSharedSecret ones are the exception: their all-zero secret must give false.
	// The invalid ones, only in X448, have public keys of the wrong length.
	private static async Task VerifyXdh<T>(XdhTestVector vector) where T : class, IKeyAgreement<T>
	{
		using T key = T.ImportPrivateKey(vector.Private);
		(bool result, byte[] output) = TryDeriveSharedSecret(key, vector.Public);

		using (Assert.Multiple())
		{
			if (vector.Result is WycheproofResult.Invalid)
			{
				await Assert.That(vector.Public.Length).IsNotEqualTo(T.PublicKeyLength);
				await Assert.That(result).IsFalse();
				await Assert.That(output).All(static value => value is DestinationSentinel);
				return;
			}

			if (vector.Shared.AsSpan().ContainsAnyExcept((byte)0))
			{
				await Assert.That(result).IsTrue();
				await Assert.That(output).IsEquivalentTo(vector.Shared, CollectionOrdering.Matching);
				return;
			}

			await Assert.That(vector.Flags).Contains("ZeroSharedSecret");
			await Assert.That(result).IsFalse();
			await Assert.That(output).All(static value => value is DestinationSentinel);
		}
	}

	// The vectors of VerifyXdh with the public key as a SubjectPublicKeyInfo and the private key as a version 1 PrivateKeyInfo, which export back unchanged.
	// One invalid vector holds the private key without its CurvePrivateKey; the others hold a public key of another curve or of the wrong length.
	// A public key whose shared secret is all zeros, a point of small order, does not import.
	private static async Task VerifyXdhDer<T>(XdhTestVector vector) where T : class, IKeyAgreement<T>
	{
		if (vector.Flags.Contains("MissingOctetString"))
		{
			await Assert.That(vector.Result).IsEqualTo(WycheproofResult.Invalid);
			await Assert.That(() => T.ImportPkcs8PrivateKey(vector.Private)).Throws<ArgumentException>().WithParameterName("source");
			return;
		}

		using T key = T.ImportPkcs8PrivateKey(vector.Private);
		byte[] pkcs8 = ExportPkcs8PrivateKey(key);
		await Assert.That(pkcs8).IsEquivalentTo(vector.Private, CollectionOrdering.Matching);

		if (vector.Result is WycheproofResult.Invalid || !vector.Shared.AsSpan().ContainsAnyExcept((byte)0))
		{
			await Assert.That(vector.Result is WycheproofResult.Invalid || vector.Flags.Contains("ZeroSharedSecret")).IsTrue();
			await Assert.That(() => T.ImportSubjectPublicKeyInfo(vector.Public)).Throws<ArgumentException>().WithParameterName("source");
			return;
		}

		using T peer = T.ImportSubjectPublicKeyInfo(vector.Public);
		byte[] subjectPublicKeyInfo = ExportSubjectPublicKeyInfo(peer);

		using (Assert.Multiple())
		{
			await Assert.That(DeriveSharedSecret(key, ExportPublicKey(peer))).IsEquivalentTo(vector.Shared, CollectionOrdering.Matching);
			await Assert.That(subjectPublicKeyInfo).IsEquivalentTo(vector.Public, CollectionOrdering.Matching);
		}
	}

	// The vectors of VerifyEcdh with the peer public key as a SubjectPublicKeyInfo, which exports back unchanged.
	// Only the valid ones import: the others have another curve, explicit parameters, a compressed point, a point off the curve, or an encoding that is not DER.
	private static async Task VerifyEcdhDer<T>(EcdhTestVector vector) where T : class, IKeyAgreement<T>
	{
		using T key = T.ImportPrivateKey(CurveCase.EncodeInteger(ModulusCase.Decode(vector.Private), T.PrivateKeyLength));

		if (vector.Result is not WycheproofResult.Valid)
		{
			await Assert.That(() => T.ImportSubjectPublicKeyInfo(vector.Public)).Throws<ArgumentException>().WithParameterName("source");
			return;
		}

		using T peer = T.ImportSubjectPublicKeyInfo(vector.Public);

		using (Assert.Multiple())
		{
			await Assert.That(ExportSubjectPublicKeyInfo(peer)).IsEquivalentTo(vector.Public, CollectionOrdering.Matching);
			await Assert.That(DeriveSharedSecret(key, ExportPublicKey(peer))).IsEquivalentTo(vector.Shared, CollectionOrdering.Matching);
		}
	}

	// The private keys, all in [1, n − 1], come in various lengths.
	// The one acceptable vector has a compressed point, which is rejected like the invalid ones.
	// ImportPublicKey takes exactly the public keys that TryDeriveSharedSecret takes.
	private static async Task VerifyEcdh<T>(EcdhEcpointTestVector vector) where T : class, IKeyAgreement<T>
	{
		using T key = T.ImportPrivateKey(CurveCase.EncodeInteger(ModulusCase.Decode(vector.Private), T.PrivateKeyLength));
		(bool result, byte[] output) = TryDeriveSharedSecret(key, vector.Public);

		if (vector.Result is WycheproofResult.Valid)
		{
			using T peer = T.ImportPublicKey(vector.Public);

			using (Assert.Multiple())
			{
				await Assert.That(result).IsTrue();
				await Assert.That(output).IsEquivalentTo(vector.Shared, CollectionOrdering.Matching);
				await Assert.That(ExportPublicKey(peer)).IsEquivalentTo(vector.Public, CollectionOrdering.Matching);
			}

			return;
		}

		using (Assert.Multiple())
		{
			if (vector.Result is WycheproofResult.Acceptable)
			{
				await Assert.That(vector.Flags).Contains("CompressedPoint");
			}

			await Assert.That(result).IsFalse();
			await Assert.That(output).All(static value => value is DestinationSentinel);
			await Assert.That(() => T.ImportPublicKey(vector.Public)).Throws<ArgumentException>();
		}
	}
}
