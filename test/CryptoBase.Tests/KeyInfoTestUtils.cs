using System.Formats.Asn1;
using static CryptoBase.Tests.TestUtils;

namespace CryptoBase.Tests;

// The DER envelopes of keys, and the private key CHOICE that ML-DSA (RFC 9881, Sec. 6) and ML-KEM (RFC 9935, Sec. 6) share.
// The builders write DER for valid input and take already-encoded fields, so that tests can build malformed ones.
internal static class KeyInfoTestUtils
{
	public static byte[] AlgorithmIdentifier(string oid, params byte[][] parameters)
	{
		return Sequence([Oid(oid), .. parameters]);
	}

	public static byte[] SubjectPublicKeyInfo(byte[] algorithmIdentifier, byte[] publicKey)
	{
		return Sequence(algorithmIdentifier, Tlv(0x03, [0, .. publicKey]));
	}

	// A version in [0, 127], and the optional fields appended as given.
	public static byte[] PrivateKeyInfo(int version, byte[] algorithmIdentifier, byte[] privateKey, params byte[][] optional)
	{
		ArgumentOutOfRangeException.ThrowIfGreaterThan((uint)version, 0x7Fu, nameof(version));

		return Sequence([[0x02, 0x01, (byte)version], algorithmIdentifier, Tlv(0x04, privateKey), .. optional]);
	}

	// The [1] publicKey of a OneAsymmetricKey, with no unused bits.
	public static byte[] PublicKeyField(byte[] publicKey)
	{
		return Tlv(0x81, [0, .. publicKey]);
	}

	// The CurvePrivateKey of RFC 8410, Sec. 7.
	public static byte[] CurvePrivateKey(byte[] key)
	{
		return Tlv(0x04, key);
	}

	// Version 2 (INTEGER 1) with publicKey if given, and with attributes, an encoded [0] field, if given.
	public static byte[] OneAsymmetricKey(byte[] algorithmIdentifier, byte[] privateKey, byte[]? publicKey = null, byte[]? attributes = null, int? version = null)
	{
		List<byte[]> optional = [];

		if (attributes is not null)
		{
			optional.Add(attributes);
		}

		if (publicKey is not null)
		{
			optional.Add(PublicKeyField(publicKey));
		}

		return PrivateKeyInfo(version ?? (publicKey is null ? 0 : 1), algorithmIdentifier, privateKey, [.. optional]);
	}

	public static byte[] SeedChoice(byte[] seed)
	{
		return Tlv(0x80, seed);
	}

	public static byte[] ExpandedKeyChoice(byte[] expandedKey)
	{
		return Tlv(0x04, expandedKey);
	}

	public static byte[] BothChoice(byte[] seed, byte[] expandedKey)
	{
		return Sequence(Tlv(0x04, seed), Tlv(0x04, expandedKey));
	}

	public static (byte[] AlgorithmIdentifier, byte[] PrivateKey) ReadPrivateKeyInfo(byte[] privateKeyInfo)
	{
		AsnReader reader = new(privateKeyInfo, AsnEncodingRules.DER);
		AsnReader contents = reader.ReadSequence();
		reader.ThrowIfNotEmpty();
		contents.ReadInteger();
		return (contents.ReadEncodedValue().ToArray(), contents.ReadOctetString());
	}

	// The subjectPublicKey is the BIT STRING contents after the unused-bits byte.
	public static (byte[] AlgorithmIdentifier, byte[] PublicKey) ReadSubjectPublicKeyInfo(byte[] subjectPublicKeyInfo)
	{
		AsnReader reader = new(subjectPublicKeyInfo, AsnEncodingRules.DER);
		AsnReader contents = reader.ReadSequence();
		reader.ThrowIfNotEmpty();
		(byte[] AlgorithmIdentifier, byte[] PublicKey) result = (contents.ReadEncodedValue().ToArray(), contents.ReadBitString(out _));
		contents.ThrowIfNotEmpty();
		return result;
	}
}
