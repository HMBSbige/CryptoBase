namespace CryptoBase.Internal;

// The DER envelopes of keys: SubjectPublicKeyInfo (RFC 5280, Sec. 4.1) and PrivateKeyInfo or OneAsymmetricKey (RFC 5958).
// The AlgorithmIdentifier is given whole in DER, so that a key of another algorithm or with other parameters does not match.
internal static class KeyInfoDer
{
	internal const byte SequenceTag = 0x30;
	internal const byte OctetStringTag = 0x04;
	internal const byte BitStringTag = 0x03;

	// seed [0] IMPLICIT OCTET STRING of RFC 9881 and RFC 9935.
	internal const byte SeedTag = 0x80;

	private static readonly Asn1Tag AttributesAsn1Tag = new(TagClass.ContextSpecific, 0, true);
	private static readonly Asn1Tag PublicKeyAsn1Tag = new(TagClass.ContextSpecific, 1);
	private static readonly Asn1Tag SeedAsn1Tag = new(TagClass.ContextSpecific, 0);

	// INTEGER 0, the version of a PrivateKeyInfo.
	private static ReadOnlySpan<byte> Version0 => [0x02, 0x01, 0x00];

	// The length of a TLV with a one-byte tag around contentLength bytes.
	internal static int GetEncodedLength(int contentLength)
	{
		Debug.Assert(contentLength >= 0);

		int lengthLength = contentLength < 0x80 ? 1 : 1 + (39 - BitOperations.LeadingZeroCount((uint)contentLength)) / 8;
		return 1 + lengthLength + contentLength;
	}

	// The length of a TLV with a one-byte tag around contentLength bytes, which may exceed int.MaxValue.
	internal static long GetLongEncodedLength(long contentLength)
	{
		int lengthLength = contentLength < 0x80 ? 1 : 1 + (71 - BitOperations.LeadingZeroCount((ulong)contentLength)) / 8;
		return 1 + lengthLength + contentLength;
	}

	internal static int WriteHeader(byte tag, int length, Span<byte> destination)
	{
		destination[0] = tag;

		if (length < 0x80)
		{
			destination[1] = (byte)length;
			return 2;
		}

		int lengthLength = (39 - BitOperations.LeadingZeroCount((uint)length)) / 8;
		destination[1] = (byte)(0x80 | lengthLength);

		for (int i = lengthLength; i > 0; --i)
		{
			destination[1 + i] = (byte)length;
			length >>= 8;
		}

		return 2 + lengthLength;
	}

	// The INTEGER of a minimal positive magnitude of fewer than 127 bytes, whose length takes one byte.
	internal static int WriteInteger(ReadOnlySpan<byte> magnitude, Span<byte> destination)
	{
		Debug.Assert(magnitude.Length < 0x7F);

		int padding = magnitude[0] >> 7;
		destination[0] = 0x02;
		destination[1] = (byte)(padding + magnitude.Length);
		destination[2] = 0;
		magnitude.CopyTo(destination.Slice(2 + padding));
		return 2 + padding + magnitude.Length;
	}

	// SEQUENCE { algorithm, BIT STRING with no unused bits }.
	internal static int GetSubjectPublicKeyInfoLength(ReadOnlySpan<byte> algorithmIdentifier, int publicKeyLength)
	{
		return GetEncodedLength(algorithmIdentifier.Length + GetEncodedLength(1 + publicKeyLength));
	}

	// A version 1 PrivateKeyInfo, SEQUENCE { INTEGER 0, algorithm, OCTET STRING }, whose privateKey holds one TLV with a one-byte tag around keyContentLength bytes.
	internal static int GetPrivateKeyInfoLength(ReadOnlySpan<byte> algorithmIdentifier, int keyContentLength)
	{
		return GetEncodedLength(Version0.Length + algorithmIdentifier.Length + GetEncodedLength(GetEncodedLength(keyContentLength)));
	}

	internal static int Write(ReadOnlySpan<byte> value, Span<byte> destination)
	{
		value.CopyTo(destination);
		return value.Length;
	}

	// The layouts are fixed, so the envelopes are written in place rather than by an AsnWriter, whose heap buffer would hold a copy of the key that the GC may move before it is erased.
	// The header writers throw before writing anything if destination cannot hold the whole encoding, so a failed export leaves it unchanged.
	// The caller writes the key at the returned offset.
	internal static int WriteSubjectPublicKeyInfoHeader(ReadOnlySpan<byte> algorithmIdentifier, int publicKeyLength, Span<byte> destination)
	{
		ArgumentOutOfRangeException.ThrowIfLessThan(destination.Length, GetSubjectPublicKeyInfoLength(algorithmIdentifier, publicKeyLength), nameof(destination));

		int offset = WriteHeader(SequenceTag, algorithmIdentifier.Length + GetEncodedLength(1 + publicKeyLength), destination);
		offset += Write(algorithmIdentifier, destination.Slice(offset));
		offset += WriteHeader(BitStringTag, 1 + publicKeyLength, destination.Slice(offset));
		destination[offset] = 0;
		return offset + 1;
	}

	internal static int WriteSubjectPublicKeyInfo(ReadOnlySpan<byte> algorithmIdentifier, ReadOnlySpan<byte> publicKey, Span<byte> destination)
	{
		int offset = WriteSubjectPublicKeyInfoHeader(algorithmIdentifier, publicKey.Length, destination);
		return offset + Write(publicKey, destination.Slice(offset));
	}

	internal static int WritePrivateKeyInfoHeader(ReadOnlySpan<byte> algorithmIdentifier, byte keyTag, int keyContentLength, Span<byte> destination)
	{
		ArgumentOutOfRangeException.ThrowIfLessThan(destination.Length, GetPrivateKeyInfoLength(algorithmIdentifier, keyContentLength), nameof(destination));

		int privateKeyLength = GetEncodedLength(keyContentLength);
		int offset = WriteHeader(SequenceTag, Version0.Length + algorithmIdentifier.Length + GetEncodedLength(privateKeyLength), destination);
		offset += Write(Version0, destination.Slice(offset));
		offset += Write(algorithmIdentifier, destination.Slice(offset));
		offset += WriteHeader(OctetStringTag, privateKeyLength, destination.Slice(offset));
		return offset + WriteHeader(keyTag, keyContentLength, destination.Slice(offset));
	}

	internal static int WritePrivateKeyInfo(ReadOnlySpan<byte> algorithmIdentifier, byte keyTag, ReadOnlySpan<byte> key, Span<byte> destination)
	{
		int offset = WritePrivateKeyInfoHeader(algorithmIdentifier, keyTag, key.Length, destination);
		return offset + Write(key, destination.Slice(offset));
	}

	// The subjectPublicKey of the SubjectPublicKeyInfo that fills source.
	internal static bool TryReadSubjectPublicKeyInfo(ReadOnlySpan<byte> algorithmIdentifier, ReadOnlySpan<byte> source, out ReadOnlySpan<byte> publicKey)
	{
		publicKey = default;

		try
		{
			ValueAsnReader reader = new(source, AsnEncodingRules.DER);
			ValueAsnReader contents = reader.ReadSequence();

			return !reader.HasData
				&& contents.ReadEncodedValue().SequenceEqual(algorithmIdentifier)
				&& contents.TryReadPrimitiveBitString(out int unusedBits, out publicKey)
				&& unusedBits is 0
				&& !contents.HasData;
		}
		catch (AsnContentException)
		{
			return false;
		}
	}

	// The privateKey of the PrivateKeyInfo or OneAsymmetricKey that fills source, and the publicKey of a version 2 OneAsymmetricKey, or empty.
	// A version 2 key without publicKey is accepted: RFC 5958, Sec. 2, sets the version from publicKey for the encoder, and the key is complete without it.
	// Attributes are skipped.
	// The results are slices of source.
	internal static bool TryReadPrivateKeyInfo(ReadOnlySpan<byte> algorithmIdentifier, ReadOnlySpan<byte> source, out ReadOnlySpan<byte> privateKey, out ReadOnlySpan<byte> publicKey)
	{
		privateKey = default;
		publicKey = default;

		try
		{
			ValueAsnReader reader = new(source, AsnEncodingRules.DER);
			ValueAsnReader contents = reader.ReadSequence();

			if (reader.HasData || !contents.TryReadInt32(out int version) || version is not (0 or 1))
			{
				return false;
			}

			if (!contents.ReadEncodedValue().SequenceEqual(algorithmIdentifier) || !contents.TryReadPrimitiveOctetString(out privateKey))
			{
				return false;
			}

			if (contents.PeekTagIs(AttributesAsn1Tag))
			{
				SkipAttributes(ref contents);
			}

			// Empty means absent, so an empty publicKey is invalid.
			if (version is 1 && contents.HasData && (!contents.TryReadPrimitiveBitString(out int unusedBits, out publicKey, PublicKeyAsn1Tag) || unusedBits is not 0 || publicKey.IsEmpty))
			{
				return false;
			}

			return !contents.HasData;
		}
		catch (AsnContentException)
		{
			return false;
		}
	}

	// The privateKey of TryReadPrivateKeyInfo that is a CurvePrivateKey (RFC 8410, Sec. 7) of keyLength bytes, an OCTET STRING with nothing after it.
	// The results are slices of source; publicKey is empty if absent.
	internal static bool TryReadCurvePrivateKeyInfo(ReadOnlySpan<byte> algorithmIdentifier, ReadOnlySpan<byte> source, int keyLength, out ReadOnlySpan<byte> key, out ReadOnlySpan<byte> publicKey)
	{
		key = default;

		if (!TryReadPrivateKeyInfo(algorithmIdentifier, source, out ReadOnlySpan<byte> privateKey, out publicKey))
		{
			return false;
		}

		try
		{
			ValueAsnReader reader = new(privateKey, AsnEncodingRules.DER);
			return TryReadOctetString(ref reader, Asn1Tag.PrimitiveOctetString, keyLength, out key) && !reader.HasData;
		}
		catch (AsnContentException)
		{
			return false;
		}
	}

	// The seed [0] IMPLICIT OCTET STRING, expandedKey OCTET STRING or both SEQUENCE CHOICE that fills source, each part of its length, as the private keys of ML-DSA (RFC 9881, Sec. 6) and ML-KEM (RFC 9935, Sec. 6) take it.
	// An absent part is empty; the results are slices of source.
	internal static bool TryReadSeedOrExpandedKey(ReadOnlySpan<byte> source, int seedLength, int expandedKeyLength, out ReadOnlySpan<byte> seed, out ReadOnlySpan<byte> expandedKey)
	{
		seed = default;
		expandedKey = default;

		try
		{
			ValueAsnReader reader = new(source, AsnEncodingRules.DER);
			bool valid = source switch
			{
				[SeedTag, ..] => TryReadOctetString(ref reader, SeedAsn1Tag, seedLength, out seed),
				[OctetStringTag, ..] => TryReadOctetString(ref reader, Asn1Tag.PrimitiveOctetString, expandedKeyLength, out expandedKey),
				[SequenceTag, ..] => TryReadBoth(ref reader, seedLength, expandedKeyLength, out seed, out expandedKey),
				_ => false
			};

			return valid && !reader.HasData;
		}
		catch (AsnContentException)
		{
			return false;
		}
	}

	private static bool TryReadBoth(scoped ref ValueAsnReader reader, int seedLength, int expandedKeyLength, out ReadOnlySpan<byte> seed, out ReadOnlySpan<byte> expandedKey)
	{
		ValueAsnReader both = reader.ReadSequence();
		expandedKey = default;

		return TryReadOctetString(ref both, Asn1Tag.PrimitiveOctetString, seedLength, out seed)
			&& TryReadOctetString(ref both, Asn1Tag.PrimitiveOctetString, expandedKeyLength, out expandedKey)
			&& !both.HasData;
	}

	private static bool TryReadOctetString(scoped ref ValueAsnReader reader, Asn1Tag tag, int length, out ReadOnlySpan<byte> value)
	{
		return reader.TryReadPrimitiveOctetString(out value, tag) && value.Length == length;
	}

	// SET OF SEQUENCE { OBJECT IDENTIFIER, SET OF ANY } in DER; the values, of unknown types, are skipped whole.
	private static void SkipAttributes(ref ValueAsnReader reader)
	{
		ValueAsnReader attributes = reader.ReadSetOf(AttributesAsn1Tag);

		while (attributes.HasData)
		{
			ValueAsnReader attribute = attributes.ReadSequence();
			attribute.ReadObjectIdentifier();
			ValueAsnReader values = attribute.ReadSetOf();
			attribute.ThrowIfNotEmpty();

			while (values.HasData)
			{
				values.ReadEncodedValue();
			}
		}
	}
}
