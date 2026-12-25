namespace CryptoBase.Rsa;

// The encodings of RFC 8017 for signatures: EMSA-PKCS1-v1_5 (Sec. 9.2) and EMSA-PSS with MGF1 (Sec. 9.1, Appendix B.2.1).
// An encoded message spans the k bytes of the modulus, the input of RSASP1 and the output of RSAVP1.
// Everything that signatures pass here is public: the message, its hash, the salt and the encoded message all follow from the signature and the public key.
// MGF1 also serves RSAES-OAEP (RsaOaep), whose inputs are secret, through Mgf1XorSecret.
internal static class RsaPadding
{
	internal const int MaxHashLength = 64;

	// EMSA-PKCS1-v1_5-ENCODE (RFC 8017, Sec. 9.2): EM = 0x00 ‖ 0x01 ‖ PS ‖ 0x00 ‖ T, where T is digestInfo followed by hash and encoded has k ≥ tLen + 11 bytes.
	internal static void EncodePkcs1(ReadOnlySpan<byte> digestInfo, ReadOnlySpan<byte> hash, Span<byte> encoded)
	{
		int separator = encoded.Length - digestInfo.Length - hash.Length - 1;
		Debug.Assert(separator >= 10);

		encoded[0] = 0x00;
		encoded[1] = 0x01;
		encoded.Slice(2, separator - 2).Fill(0xFF);
		encoded[separator] = 0x00;
		digestInfo.CopyTo(encoded.Slice(separator + 1));
		hash.CopyTo(encoded.Slice(encoded.Length - hash.Length));
	}

	// EMSA-PSS-ENCODE (RFC 8017, Sec. 9.1.1) of mHash with MGF1, both with THash, and salt, for emBits = modBits − 1: EM fills the last emLen bytes of encoded, after a zero byte where emLen = k − 1.
	// The caller has checked that emLen ≥ hLen + sLen + 2 (step 3).
	internal static void EncodePss<THash>(ReadOnlySpan<byte> mHash, ReadOnlySpan<byte> salt, int modulusBits, Span<byte> encoded) where THash : IOneShotHashAlgorithm
	{
		int hashLength = THash.HashLength;
		int emBits = modulusBits - 1;
		Span<byte> em = encoded.Slice(encoded.Length - RsaSignatureEncoding.GetPssEncodedLength(modulusBits));
		Debug.Assert(em.Length >= hashLength + salt.Length + 2);

		encoded.Slice(0, encoded.Length - em.Length).Clear();

		// Steps 5 and 6: H = Hash(0x00 × 8 ‖ mHash ‖ salt), in its place in EM.
		Span<byte> db = em.Slice(0, em.Length - hashLength - 1);
		Span<byte> h = em.Slice(db.Length, hashLength);
		RsaSignatureEncoding.HashPrefixed<THash>(mHash, salt, h);

		// Steps 7 and 8: DB = PS ‖ 0x01 ‖ salt.
		int paddingLength = db.Length - salt.Length - 1;
		db.Slice(0, paddingLength).Clear();
		db[paddingLength] = 0x01;
		salt.CopyTo(db.Slice(paddingLength + 1));

		// Steps 9 to 12.
		RsaSignatureEncoding.Mgf1Xor<THash>(h, db);
		db[0] &= (byte)(0xFF >> 8 * em.Length - emBits);
		em[^1] = 0xBC;
	}

	// destination ^= MGF1(seed, destination.Length) with THash (RFC 8017, Appendix B.2.1), for the secret inputs of RSAES-OAEP, with a seed of any length.
	// One-shot hashing as in RsaSignatureEncoding.Mgf1Xor would leave on the stack a core that holds the last block of the secret input and the hash, so this erases its cores and the mask.
	internal static void Mgf1XorSecret<THash>(ReadOnlySpan<byte> seed, Span<byte> destination) where THash : unmanaged, IHashCore<THash>
	{
		int hashLength = THash.HashLength;
		Span<byte> counterBytes = stackalloc byte[sizeof(uint)];
		Span<byte> mask = stackalloc byte[MaxHashLength].Slice(0, hashLength);
		THash.Initialize(out THash prefix);
		THash core = default;
		prefix.Append(seed);

		for (uint counter = 0; !destination.IsEmpty; ++counter)
		{
			core = prefix;
			BinaryPrimitives.WriteUInt32BigEndian(counterBytes, counter);
			core.Append(counterBytes);
			core.Finalize(mask);

			int length = Math.Min(hashLength, destination.Length);
			FastUtils.Xor(mask, destination, destination, length);
			destination = destination.Slice(length);
		}

		prefix.ZeroMemory();
		core.ZeroMemory();
		mask.ZeroMemory();
	}
}
