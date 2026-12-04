using CryptoBase.Abstractions.KeyAgreements;
using CryptoBase.KeyAgreements.Xdh;
using System.Numerics;
using static CryptoBase.Tests.KeyAgreements.KeyAgreementTestUtils;
using static CryptoBase.Tests.KeyInfoTestUtils;
using static CryptoBase.Tests.TestUtils;

namespace CryptoBase.Tests.KeyAgreements.Xdh;

// The DER encodings of RFC 8410 specific to X25519 and X448; DerKeyContractTest checks the round trips, lengths, buffers and the RFC 5958 and RFC 5280 envelopes, and the Wycheproof tests check more keys in DER.
[GenerateGenericTest(typeof(X25519))]
[GenerateGenericTest(typeof(X448))]
internal sealed class XdhEncodingTest<T> where T : class, IKeyAgreement<T>
{
	// id-X25519 or id-X448 (RFC 8410, Sec. 3); the u-coordinate of the base point and the field prime (RFC 7748).
	private static readonly (string Oid, BigInteger BaseU, BigInteger P) Curve = typeof(T) == typeof(X25519)
		? ("1.3.101.110", 9, (BigInteger.One << 255) - 19)
		: ("1.3.101.111", 5, (BigInteger.One << 448) - (BigInteger.One << 224) - 1);

	// ReSharper disable once StaticMemberInGenericType
	private static readonly byte[] Identifier = AlgorithmIdentifier(Curve.Oid);

	// The public key as the key holds it, and a version 1 PrivateKeyInfo with the private key alone (RFC 8410, Secs. 4 and 7).
	[Test]
	public async Task ExportsTheEncodingsOfRfc8410()
	{
		using T key = T.GenerateKey();
		byte[] privateKey = ExportPrivateKey(key);
		byte[] publicKey = ExportPublicKey(key);

		using (Assert.Multiple())
		{
			await Assert.That(ExportSubjectPublicKeyInfo(key)).IsEquivalentTo(SubjectPublicKeyInfo(Identifier, publicKey), CollectionOrdering.Matching);
			await Assert.That(ExportPkcs8PrivateKey(key)).IsEquivalentTo(PrivateKeyInfo(0, Identifier, CurvePrivateKey(privateKey)), CollectionOrdering.Matching);
		}
	}

	// RFC 8410, Appendix A, counts an unclamped private key among incorrect keys; RFC 7748, Sec. 5, gives the bits.
	// A fixed bit of a key drawn at random is wrong with probability 1/2, so 16 keys miss a check that GenerateKey lacks with probability 2^−16.
	[Test]
	public async Task GeneratedPrivateKeysAreClamped()
	{
		using (Assert.Multiple())
		{
			for (int i = 0; i < 16; ++i)
			{
				using T key = T.GenerateKey();
				byte[] privateKey = ExportPrivateKey(key);
				bool clamped = typeof(T) == typeof(X25519) ? (privateKey[0] & 7) is 0 && (privateKey[^1] & 0xC0) is 0x40 : (privateKey[0] & 3) is 0 && (privateKey[^1] & 0x80) is 0x80;

				await Assert.That(clamped).IsTrue().Because(Convert.ToHexString(privateKey));
			}
		}
	}

	// A public key in another encoding of its u-coordinate keeps that encoding and gives the shared secrets of the canonical one.
	[Test]
	public async Task PublicKeysKeepTheirEncoding()
	{
		using T key = T.GenerateKey();
		(byte[] canonical, byte[] nonCanonical) = NonCanonicalPublicKey();
		byte[] subjectPublicKeyInfo = SubjectPublicKeyInfo(Identifier, nonCanonical);
		using T fromPublicKey = T.ImportPublicKey(nonCanonical);
		using T fromSubjectPublicKeyInfo = T.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo);

		using (Assert.Multiple())
		{
			foreach (T imported in (T[])[fromPublicKey, fromSubjectPublicKeyInfo])
			{
				await Assert.That(ExportPublicKey(imported)).IsEquivalentTo(nonCanonical, CollectionOrdering.Matching);
				await Assert.That(ExportSubjectPublicKeyInfo(imported)).IsEquivalentTo(subjectPublicKeyInfo, CollectionOrdering.Matching);
			}

			await Assert.That(DeriveSharedSecret(key, nonCanonical)).IsEquivalentTo(DeriveSharedSecret(key, canonical), CollectionOrdering.Matching);
		}
	}

	[Test]
	public async Task RejectsMalformedOrInconsistentEncodings()
	{
		using T key = T.GenerateKey();
		byte[] privateKey = ExportPrivateKey(key);
		byte[] publicKey = ExportPublicKey(key);
		byte[] curvePrivateKey = CurvePrivateKey(privateKey);

		byte[][] privateKeys =
		[
			// A public key that does not match byte for byte, though it encodes the same u-coordinate.
			.. NonCanonicalEncodings(publicKey).Select(encoding => PrivateKeyInfo(1, Identifier, curvePrivateKey, PublicKeyField(encoding))),
			// A private key of the wrong length, not in a CurvePrivateKey, not in DER, followed by more, or absent.
			PrivateKeyInfo(0, Identifier, CurvePrivateKey(privateKey.AsSpan(1).ToArray())), PrivateKeyInfo(0, Identifier, CurvePrivateKey([.. privateKey, 0])),
			PrivateKeyInfo(0, Identifier, privateKey), PrivateKeyInfo(0, Identifier, [0x03, (byte)privateKey.Length, .. privateKey]),
			PrivateKeyInfo(0, Identifier, [0x04, 0x81, (byte)privateKey.Length, .. privateKey]), PrivateKeyInfo(0, Identifier, [.. curvePrivateKey, 0x05, 0x00]),
			PrivateKeyInfo(0, Identifier, [])
		];

		byte[][] subjectPublicKeyInfos =
		[
			SubjectPublicKeyInfo(Identifier, publicKey.AsSpan(1).ToArray()), SubjectPublicKeyInfo(Identifier, [.. publicKey, 0]), SubjectPublicKeyInfo(Identifier, [])
		];

		using (Assert.Multiple())
		{
			for (int i = 0; i < privateKeys.Length; ++i)
			{
				byte[] encoding = privateKeys[i];
				await Assert.That(() => T.ImportPkcs8PrivateKey(encoding)).Throws<ArgumentException>().WithParameterName("source").Because($"private key {i}");
			}

			for (int i = 0; i < subjectPublicKeyInfos.Length; ++i)
			{
				byte[] encoding = subjectPublicKeyInfos[i];
				await Assert.That(() => T.ImportSubjectPublicKeyInfo(encoding)).Throws<ArgumentException>().WithParameterName("source").Because($"public key {i}");
			}
		}
	}

	// The import sets the key before it compares the public key, so it must erase the key when they differ.
	[Test]
	public async Task FailedPkcs8ImportErasesTheKey()
	{
		using T key = T.GenerateKey();
		using T other = T.GenerateKey();
		byte[] encoding = PrivateKeyInfo(1, Identifier, CurvePrivateKey(ExportPrivateKey(key)), PublicKeyField(ExportPublicKey(other)));
		X25519Key x25519 = default;
		X448Key x448 = default;

		if (typeof(T) == typeof(X25519))
		{
			await Assert.That(() => x25519.ImportPkcs8PrivateKey(encoding)).Throws<ArgumentException>().WithParameterName("source");
		}
		else
		{
			await Assert.That(() => x448.ImportPkcs8PrivateKey(encoding)).Throws<ArgumentException>().WithParameterName("source");
		}

		// The key of the other type stays default.
		await Assert.That(IsZero(in x25519) && IsZero(in x448)).IsTrue();
	}

	// The base point, 9 or 5, and its encoding plus p, which fits in the encoding of either curve.
	private static (byte[] Canonical, byte[] NonCanonical) NonCanonicalPublicKey()
	{
		return (Encode(Curve.BaseU), Encode(Curve.BaseU + Curve.P));
	}

	// The other encodings of the u-coordinate of a random public key: for X25519 with bit 255 set, which it ignores; X448 counts every bit, and u + p overflows for nearly every u.
	private static byte[][] NonCanonicalEncodings(byte[] publicKey)
	{
		if (typeof(T) != typeof(X25519))
		{
			return [];
		}

		byte[] withTopBit = (byte[])publicKey.Clone();
		withTopBit[^1] |= 0x80;
		return [withTopBit];
	}

	private static byte[] Encode(BigInteger value)
	{
		byte[] encoding = new byte[T.PublicKeyLength];
		value.TryWriteBytes(encoding, out _, isUnsigned: true);
		return encoding;
	}
}
