using CryptoBase.Abstractions.Signatures;
using CryptoBase.Signatures.Ecdsa;
using CryptoBase.Tests.EllipticCurves;
using System.Formats.Asn1;
using System.Numerics;
using System.Security.Cryptography;
using static CryptoBase.Tests.TestUtils;

namespace CryptoBase.Tests.Signatures.Ecdsa;

internal static class EcdsaTestUtils
{
	public const string ECPublicKeyOid = "1.2.840.10045.2.1";

	public static readonly SignatureAlgorithm[] Algorithms = [SignatureAlgorithm.EcdsaSha256, SignatureAlgorithm.EcdsaSha384, SignatureAlgorithm.EcdsaSha512];

	public static (string Name, ECCurve Curve) NamedCurve<T>() where T : class, IEcdsa<T>
	{
		return typeof(T).Name switch
		{
			nameof(EcdsaP256) => ("secp256r1", ECCurve.NamedCurves.nistP256),
			nameof(EcdsaP384) => ("secp384r1", ECCurve.NamedCurves.nistP384),
			nameof(EcdsaP521) => ("secp521r1", ECCurve.NamedCurves.nistP521),
			_ => throw new NotSupportedException(typeof(T).Name)
		};
	}

	public static CurveCase CurveOf<T>() where T : class, IEcdsa<T>
	{
		return CurveCase.Named(NamedCurve<T>().Name);
	}

	public static byte[] Hash(SignatureAlgorithm algorithm, ReadOnlySpan<byte> message)
	{
		return algorithm switch
		{
			SignatureAlgorithm.EcdsaSha256 => SHA256.HashData(message),
			SignatureAlgorithm.EcdsaSha384 => SHA384.HashData(message),
			SignatureAlgorithm.EcdsaSha512 => SHA512.HashData(message),
			_ => throw new NotSupportedException(algorithm.ToString())
		};
	}

	public static HashAlgorithmName HashName(SignatureAlgorithm algorithm)
	{
		return algorithm switch
		{
			SignatureAlgorithm.EcdsaSha256 => HashAlgorithmName.SHA256,
			SignatureAlgorithm.EcdsaSha384 => HashAlgorithmName.SHA384,
			SignatureAlgorithm.EcdsaSha512 => HashAlgorithmName.SHA512,
			_ => throw new NotSupportedException(algorithm.ToString())
		};
	}

	public static byte[] ExportPrivateKey<T>(T key) where T : class, IEcdsa<T>
	{
		byte[] privateKey = new byte[T.PrivateKeyLength];
		key.ExportPrivateKey(privateKey);
		return privateKey;
	}

	public static byte[] ExportPublicKey<T>(T key) where T : class, IEcdsa<T>
	{
		byte[] publicKey = new byte[T.PublicKeyLength];
		key.ExportPublicKey(publicKey);
		return publicKey;
	}

	public static byte[] Sign<T>(T key, SignatureAlgorithm algorithm, ReadOnlySpan<byte> message, ReadOnlySpan<byte> additionalData) where T : class, IEcdsa<T>
	{
		byte[] signature = new byte[key.GetMaxSignatureLength(algorithm)];
		int written = key.Sign(algorithm, message, additionalData, signature);
		return signature.AsSpan(0, written).ToArray();
	}

	public static byte[] SignHash<T>(T key, SignatureAlgorithm algorithm, ReadOnlySpan<byte> hash, ReadOnlySpan<byte> additionalData) where T : class, IEcdsa<T>
	{
		byte[] signature = new byte[key.GetMaxSignatureLength(algorithm)];
		int written = key.SignHash(algorithm, hash, additionalData, signature);
		return signature.AsSpan(0, written).ToArray();
	}

	// Encoded here rather than by the code under test, so that r and s may lie outside [1, n − 1].
	public static byte[] DerSignature(BigInteger r, BigInteger s)
	{
		AsnWriter writer = new(AsnEncodingRules.DER);

		using (writer.PushSequence())
		{
			writer.WriteInteger(r);
			writer.WriteInteger(s);
		}

		return writer.Encode();
	}

	public static (BigInteger R, BigInteger S) ReadDerSignature(byte[] signature)
	{
		AsnReader reader = new(signature, AsnEncodingRules.DER);
		AsnReader sequence = reader.ReadSequence();
		BigInteger r = sequence.ReadInteger();
		BigInteger s = sequence.ReadInteger();
		sequence.ThrowIfNotEmpty();
		reader.ThrowIfNotEmpty();
		return (r, s);
	}

	public static byte[] Integer(BigInteger value)
	{
		return Tlv(0x02, value.ToByteArray(isBigEndian: true));
	}

	// Written here rather than by the code under test.
	public static byte[] Header(byte tag, int length)
	{
		return length switch
		{
			< 0x80 => [tag, (byte)length],
			< 0x100 => [tag, 0x81, (byte)length],
			_ => [tag, 0x82, (byte)(length >> 8), (byte)length]
		};
	}

	public static byte[] LongForm(byte tag, byte[] contents)
	{
		return contents.Length < 0x80 ? [tag, 0x81, (byte)contents.Length, .. contents] : [tag, 0x82, 0, (byte)contents.Length, .. contents];
	}

	public static byte[] AlgorithmIdentifier(string curveOid)
	{
		return KeyInfoTestUtils.AlgorithmIdentifier(ECPublicKeyOid, Oid(curveOid));
	}

	public static byte[] ECPrivateKey(int version, byte[] d, string? curveOid, byte[]? publicKey, byte[]? trailing = null)
	{
		return Sequence(Tlv(0x02, [(byte)version]), Tlv(0x04, d), curveOid is null ? [] : Tlv(0xA0, Oid(curveOid)), publicKey is null ? [] : Tlv(0xA1, Tlv(0x03, [0, .. publicKey])), trailing ?? []);
	}

	public static byte[] Pkcs8(string curveOid, byte[] ecPrivateKey, byte[]? publicKey = null)
	{
		return KeyInfoTestUtils.OneAsymmetricKey(AlgorithmIdentifier(curveOid), ecPrivateKey, publicKey);
	}

	// The ECPrivateKey with and without the curve and the public key q of d, and with q in the outer structure.
	public static byte[][] Pkcs8EncodingsWithOptionalParts(string curveOid, byte[] d, byte[] q)
	{
		return
		[
			Pkcs8(curveOid, ECPrivateKey(1, d, null, null)), Pkcs8(curveOid, ECPrivateKey(1, d, curveOid, null)), Pkcs8(curveOid, ECPrivateKey(1, d, null, q)),
			Pkcs8(curveOid, ECPrivateKey(1, d, curveOid, q)), Pkcs8(curveOid, ECPrivateKey(1, d, null, null), q), Pkcs8(curveOid, ECPrivateKey(1, d, curveOid, q), q)
		];
	}

	// Encodings of d, with the public key q, that must not import: another curve or public key, another version, a private key out of range or of the wrong length,
	// fields out of order, of the wrong type or with bytes after them, and trailing bytes.
	// The raw imports check the range of d; n here shows that this path checks it too.
	public static byte[][] InvalidPkcs8Encodings(CurveCase curve, byte[] d, byte[] q, byte[] otherQ)
	{
		string curveOid = curve.Parameters.Oid;
		string otherCurveOid = CurveCase.All().First(candidate => candidate.Name != curve.Name).Parameters.Oid;
		byte[] compressedQ = [(byte)(2 + (q[^1] & 1)), .. q.AsSpan(1, curve.FieldLength)];
		byte[] valid = ECPrivateKey(1, d, curveOid, q);

		return
		[
			Pkcs8(curveOid, ECPrivateKey(1, d, otherCurveOid, q)), Pkcs8(curveOid, ECPrivateKey(1, d, curveOid, otherQ)), Pkcs8(curveOid, ECPrivateKey(1, d, curveOid, compressedQ)),
			Pkcs8(curveOid, ECPrivateKey(1, d, null, otherQ)), Pkcs8(curveOid, ECPrivateKey(1, d, null, null), compressedQ),
			Pkcs8(curveOid, ECPrivateKey(0, d, curveOid, q)), Pkcs8(curveOid, ECPrivateKey(2, d, curveOid, q)),
			Pkcs8(curveOid, ECPrivateKey(1, d.AsSpan(1).ToArray(), curveOid, null)), Pkcs8(curveOid, ECPrivateKey(1, [0, .. d], curveOid, null)),
			Pkcs8(curveOid, ECPrivateKey(1, curve.EncodeScalar(curve.Order), null, null)),
			Pkcs8(curveOid, ECPrivateKey(1, d, curveOid, q, [0x05, 0x00])), Pkcs8(curveOid, [.. valid, 0x05, 0x00]), Pkcs8(curveOid, [.. valid, 0]),
			Pkcs8(curveOid, ECPrivateKey(1, d, null, null, [.. Tlv(0xA1, Tlv(0x03, [0, .. q])), .. Tlv(0xA0, Oid(curveOid))])),
			Pkcs8(curveOid, ECPrivateKey(1, d, null, null, Tlv(0xA0, [0x05, 0x00]))), Pkcs8(curveOid, ECPrivateKey(1, d, null, null, Tlv(0xA2, [0x05, 0x00]))),
			Pkcs8(curveOid, ECPrivateKey(1, d, null, null, Tlv(0xA1, Tlv(0x03, [1, .. q])))), Pkcs8(curveOid, ECPrivateKey(1, d, null, null, Tlv(0xA1, Tlv(0x04, q)))),
			Pkcs8(curveOid, ECPrivateKey(1, d, null, null, Tlv(0xA1, Tlv(0x03, [0, .. q]), [0x05, 0x00]))), Pkcs8(curveOid, ECPrivateKey(1, d, null, null, Tlv(0xA0, Oid(curveOid), [0x05, 0x00]))),
			Pkcs8(curveOid, ECPrivateKey(1, d, curveOid, q, Tlv(0xA1, Tlv(0x03, [0, .. q])))), Pkcs8(curveOid, [0x04, (byte)d.Length, .. d]),
			Pkcs8(curveOid, ECPrivateKey(1, d, curveOid, [])), Pkcs8(otherCurveOid, valid)
		];
	}
}
