using CryptoBase.Hashes;
using CryptoBase.Hashes.Sha2;

namespace CryptoBase.Internal;

// The managed and platform keys use different public operations but accept the same signature encodings.
internal static class RsaSignatureEncoding
{
	private const int MaxHashLength = SHA512.HashSizeInBytes;

	// emLen = ⌈(modBits − 1)/8⌉ (RFC 8017, Sec. 8.1.1, step 1), one byte short of k where modBits − 1 is a multiple of 8.
	internal static int GetPssEncodedLength(int modulusBits)
	{
		return (modulusBits + 6) / 8;
	}

	// The algorithm fits. encoded holds the k bytes of RSAVP1; PSS verification changes it.
	internal static bool Verify(SignatureAlgorithm algorithm, ReadOnlySpan<byte> message, Span<byte> encoded, int modulusBits)
	{
		return algorithm switch
		{
			SignatureAlgorithm.RsaPkcs1Sha256 => VerifyPkcs1<Sha256Core>(Pkcs1DigestInfo.Sha256, Pkcs1DigestInfo.Sha256WithoutParameters, message, encoded),
			SignatureAlgorithm.RsaPkcs1Sha384 => VerifyPkcs1<Sha384Core>(Pkcs1DigestInfo.Sha384, Pkcs1DigestInfo.Sha384WithoutParameters, message, encoded),
			SignatureAlgorithm.RsaPkcs1Sha512 => VerifyPkcs1<Sha512Core>(Pkcs1DigestInfo.Sha512, Pkcs1DigestInfo.Sha512WithoutParameters, message, encoded),
			SignatureAlgorithm.RsaPssSha256 => VerifyPss<Sha256Core>(message, encoded, modulusBits),
			SignatureAlgorithm.RsaPssSha384 => VerifyPss<Sha384Core>(message, encoded, modulusBits),
			_ => VerifyPss<Sha512Core>(message, encoded, modulusBits)
		};
	}

	// RSASSA-PKCS1-V1_5-VERIFY (RFC 8017, Sec. 8.2.2), for a DigestInfo with NULL parameters or without them.
	private static bool VerifyPkcs1<THash>(ReadOnlySpan<byte> digestInfo, ReadOnlySpan<byte> digestInfoWithoutParameters, ReadOnlySpan<byte> message, ReadOnlySpan<byte> encoded) where THash : IOneShotHashAlgorithm
	{
		Span<byte> hash = stackalloc byte[MaxHashLength].Slice(0, THash.HashLength);
		PreferredHash.HashData<THash>(message, hash);
		return Pkcs1DigestInfo.IsEncoding(encoded, digestInfo, hash) || Pkcs1DigestInfo.IsEncoding(encoded, digestInfoWithoutParameters, hash);
	}

	// EMSA-PSS-VERIFY (RFC 8017, Sec. 9.1.2) with MGF1, sLen = hLen and emBits = modBits − 1.
	private static bool VerifyPss<THash>(ReadOnlySpan<byte> message, Span<byte> encoded, int modulusBits) where THash : IOneShotHashAlgorithm
	{
		int hashLength = THash.HashLength;
		Span<byte> mHash = stackalloc byte[MaxHashLength].Slice(0, hashLength);
		PreferredHash.HashData<THash>(message, mHash);
		int emBits = modulusBits - 1;
		int emLength = GetPssEncodedLength(modulusBits);
		int zeroBits = 8 * emLength - emBits;

		// I2OSP into emLen bytes (Sec. 8.1.2, step 2c) fails if a byte before EM is not zero; RsaAlgorithms.Fitting has checked step 3.
		if (encoded.Slice(0, encoded.Length - emLength).ContainsAnyExcept((byte)0x00))
		{
			return false;
		}

		Span<byte> em = encoded.Slice(encoded.Length - emLength);

		// Steps 4 to 6.
		Span<byte> db = em.Slice(0, emLength - hashLength - 1);
		ReadOnlySpan<byte> h = em.Slice(db.Length, hashLength);

		if (em[^1] is not 0xBC || db[0] >> 8 - zeroBits is not 0)
		{
			return false;
		}

		// Steps 7 to 9.
		Mgf1Xor<THash>(h, db);
		db[0] &= (byte)(0xFF >> zeroBits);

		// Step 10: PS of emLen − 2 × hLen − 2 zero bytes, then 0x01.
		int paddingLength = db.Length - hashLength - 1;

		if (db.Slice(0, paddingLength).ContainsAnyExcept((byte)0x00) || db[paddingLength] is not 0x01)
		{
			return false;
		}

		// Steps 11 to 14: H' = Hash(0x00 × 8 ‖ mHash ‖ salt).
		Span<byte> expected = stackalloc byte[MaxHashLength].Slice(0, hashLength);
		HashPrefixed<THash>(mHash, db.Slice(db.Length - hashLength), expected);
		return h.SequenceEqual(expected);
	}

	// destination = Hash(0x00 × 8 ‖ mHash ‖ salt), the hash of M' (RFC 8017, Sec. 9.1.1, step 5), for a salt no longer than the hash.
	internal static void HashPrefixed<THash>(ReadOnlySpan<byte> mHash, ReadOnlySpan<byte> salt, Span<byte> destination) where THash : IOneShotHashAlgorithm
	{
		Span<byte> prefixed = stackalloc byte[8 + 2 * MaxHashLength].Slice(0, 8 + mHash.Length + salt.Length);

		prefixed.Slice(0, 8).Clear();
		mHash.CopyTo(prefixed.Slice(8));
		salt.CopyTo(prefixed.Slice(8 + mHash.Length));
		PreferredHash.HashData<THash>(prefixed, destination);
	}

	// destination ^= MGF1(seed, destination.Length) with THash (RFC 8017, Appendix B.2.1); seed is as long as the hash.
	internal static void Mgf1Xor<THash>(ReadOnlySpan<byte> seed, Span<byte> destination) where THash : IOneShotHashAlgorithm
	{
		int hashLength = THash.HashLength;
		Span<byte> input = stackalloc byte[MaxHashLength + 4].Slice(0, seed.Length + 4);
		Span<byte> mask = stackalloc byte[MaxHashLength].Slice(0, hashLength);
		seed.CopyTo(input);

		for (uint counter = 0; !destination.IsEmpty; ++counter)
		{
			BinaryPrimitives.WriteUInt32BigEndian(input.Slice(seed.Length), counter);
			PreferredHash.HashData<THash>(input, mask);

			int length = Math.Min(hashLength, destination.Length);
			FastUtils.Xor(mask, destination, destination, length);
			destination = destination.Slice(length);
		}
	}
}
