namespace CryptoBase.Hashes.Sha2;

internal partial struct Sha256State
{
	[MethodImpl(MethodImplOptions.AggressiveOptimization)]
	private void ProcessBlocksVector128(ReadOnlySpan<byte> source)
	{
		Debug.Assert(AdvSimd.Arm64.IsSupported || Ssse3.IsSupported);
		Debug.Assert(!source.IsEmpty);
		Debug.Assert(source.Length % BlockSizeInBytes is 0);

		if
		(
			!Avx2.IsSupported
			&& Ssse3.IsSupported
			&& source.Length > BlockSizeInBytes
			&& ByteSpans.Overlaps(source.Slice(BlockSizeInBytes), MemoryMarshal.AsBytes(MemoryMarshal.CreateReadOnlySpan(ref _h0, 8)))
		)
		{
			// Later blocks that overlap the chaining state must see each block's writeback.
			ProcessBlocksSoftware(source);
			return;
		}

		ref byte block = ref MemoryMarshal.GetReference(source);
		int remainingLength = source.Length;
		uint h0 = _h0;
		uint h1 = _h1;
		uint h2 = _h2;
		uint h3 = _h3;
		uint h4 = _h4;
		uint h5 = _h5;
		uint h6 = _h6;
		uint h7 = _h7;
		ref uint roundConstant0 = ref MemoryMarshal.GetReference(RoundConstants);
		Unsafe.SkipInit(out InlineArray4<uint> roundInputBuffer);
		ref uint roundInput0 = ref roundInputBuffer[0];

		do
		{
			Vector128<uint> words0 = HashCoreUtils.LoadBigEndianWords(ref block, 0);
			Vector128<uint> words1 = HashCoreUtils.LoadBigEndianWords(ref block, 16);
			Vector128<uint> words2 = HashCoreUtils.LoadBigEndianWords(ref block, 32);
			Vector128<uint> words3 = HashCoreUtils.LoadBigEndianWords(ref block, 48);
			uint a = h0;
			uint b = h1;
			uint c = h2;
			uint d = h3;
			uint e = h4;
			uint f = h5;
			uint g = h6;
			uint h = h7;
			uint sigma0Carry = 0;
			uint bcXor = b ^ c;

			StoreRoundInputVector128(words0, 0, ref roundInput0);
			CompressFourRounds(ref a, ref b, ref c, ref d, ref e, ref f, ref g, ref h, ref roundInput0, ref sigma0Carry, ref bcXor);
			StoreRoundInputVector128(words1, 4, ref roundInput0);
			CompressFourRounds(ref e, ref f, ref g, ref h, ref a, ref b, ref c, ref d, ref roundInput0, ref sigma0Carry, ref bcXor);
			StoreRoundInputVector128(words2, 8, ref roundInput0);
			CompressFourRounds(ref a, ref b, ref c, ref d, ref e, ref f, ref g, ref h, ref roundInput0, ref sigma0Carry, ref bcXor);
			StoreRoundInputVector128(words3, 12, ref roundInput0);

			for (int round = 16; round < 64; round += 16)
			{
				(Vector128<uint> roundConstants0, Vector128<uint> roundConstants1) = LoadVectorRoundConstants(ref roundConstant0, round);
				(Vector128<uint> roundConstants2, Vector128<uint> roundConstants3) = LoadVectorRoundConstants(ref roundConstant0, round + 8);
				words0 = UpdateScheduleAndCompressFourRoundsVector128(words0, words1, words2, words3, ref e, ref f, ref g, ref h, ref a, ref b, ref c, ref d, roundConstants0, ref roundInput0, ref sigma0Carry, ref bcXor);
				words1 = UpdateScheduleAndCompressFourRoundsVector128(words1, words2, words3, words0, ref a, ref b, ref c, ref d, ref e, ref f, ref g, ref h, roundConstants1, ref roundInput0, ref sigma0Carry, ref bcXor);
				words2 = UpdateScheduleAndCompressFourRoundsVector128(words2, words3, words0, words1, ref e, ref f, ref g, ref h, ref a, ref b, ref c, ref d, roundConstants2, ref roundInput0, ref sigma0Carry, ref bcXor);
				words3 = UpdateScheduleAndCompressFourRoundsVector128(words3, words0, words1, words2, ref a, ref b, ref c, ref d, ref e, ref f, ref g, ref h, roundConstants3, ref roundInput0, ref sigma0Carry, ref bcXor);
			}

			CompressFourRounds(ref e, ref f, ref g, ref h, ref a, ref b, ref c, ref d, ref roundInput0, ref sigma0Carry, ref bcXor);
			a += sigma0Carry;

			h0 += a;
			h1 += b;
			h2 += c;
			h3 += d;
			h4 += e;
			h5 += f;
			h6 += g;
			h7 += h;
			block = ref Unsafe.Add(ref block, BlockSizeInBytes);
			remainingLength -= BlockSizeInBytes;
		} while (remainingLength is not 0);

		_h0 = h0;
		_h1 = h1;
		_h2 = h2;
		_h3 = h3;
		_h4 = h4;
		_h5 = h5;
		_h6 = h6;
		_h7 = h7;
	}

	[MethodImpl(MethodImplOptions.AggressiveInlining)]
	private static Vector128<uint> AlignWords(Vector128<uint> low, Vector128<uint> high)
	{
		return AdvSimd.Arm64.IsSupported ? AdvSimd.ExtractVector128(low, high, 1) : Ssse3.AlignRight(high, low, 4);
	}

	[MethodImpl(MethodImplOptions.AggressiveInlining)]
	private static (Vector128<uint>, Vector128<uint>) LoadVectorRoundConstants(ref uint source, int offset)
	{
		if (AdvSimd.Arm64.IsSupported)
		{
			return LoadArm64RoundConstants(ref source, offset);
		}

		return (Vector128.LoadUnsafe(ref source, (uint)offset), Vector128.LoadUnsafe(ref source, (uint)(offset + 4)));
	}

	[MethodImpl(MethodImplOptions.AggressiveInlining)]
	private static Vector128<uint> UpdateScheduleAndCompressFourRoundsVector128
	(
		Vector128<uint> words0, Vector128<uint> words1, Vector128<uint> words2, Vector128<uint> words3,
		ref uint a, ref uint b, ref uint c, ref uint d, ref uint e, ref uint f, ref uint g, ref uint h,
		Vector128<uint> roundConstants,
		ref uint roundInput0,
		ref uint sigma0Carry,
		ref uint bcXor
	)
	{
		Vector128<uint> sigma0Input = AlignWords(words0, words1);
		Vector128<uint> result = words0 + AlignWords(words2, words3);
		Vector128<uint> sigma0Rotate7 = sigma0Input.RotateRightUInt32(7);

		CompressDeferredRound(ref a, ref b, ref d, ref e, ref f, ref g, ref h, roundInput0, ref sigma0Carry, ref bcXor);

		Vector128<uint> sigma0Rotate18 = sigma0Input.RotateRightUInt32(18);
		Vector128<uint> sigma0Shift3 = sigma0Input >>> 3;
		result += sigma0Shift3 ^ sigma0Rotate7 ^ sigma0Rotate18;

		CompressDeferredRound(ref h, ref a, ref c, ref d, ref e, ref f, ref g, Unsafe.Add(ref roundInput0, 1), ref sigma0Carry, ref bcXor);

		Vector128<uint> sigma1Input = AdvSimd.Arm64.IsSupported ? AdvSimd.ExtractVector128(words3, Vector128<uint>.Zero, 2) : Sse2.ShiftRightLogical128BitLane(words3, 8);
		result += SmallSigma1Vector128(sigma1Input);

		CompressDeferredRound(ref g, ref h, ref b, ref c, ref d, ref e, ref f, Unsafe.Add(ref roundInput0, 2), ref sigma0Carry, ref bcXor);

		Vector128<uint> dependentInput = AdvSimd.Arm64.IsSupported ? AdvSimd.ExtractVector128(Vector128<uint>.Zero, result, 2) : Sse2.ShiftLeftLogical128BitLane(result, 8);
		result += SmallSigma1Vector128(dependentInput);

		CompressDeferredRound(ref f, ref g, ref a, ref b, ref c, ref d, ref e, Unsafe.Add(ref roundInput0, 3), ref sigma0Carry, ref bcXor);

		StoreRoundInputVector128(result, roundConstants, ref roundInput0);
		return result;
	}

	[MethodImpl(MethodImplOptions.AggressiveInlining)]
	private static Vector128<uint> SmallSigma1Vector128(Vector128<uint> value)
	{
		Vector128<uint> rotate17 = value.RotateRightUInt32(17);
		Vector128<uint> rotate19 = value.RotateRightUInt32(19);
		return value >>> 10 ^ rotate17 ^ rotate19;
	}

	[MethodImpl(MethodImplOptions.AggressiveInlining)]
	private static void StoreRoundInputVector128(Vector128<uint> words, int round, ref uint roundInput0)
	{
		ref uint roundConstant0 = ref MemoryMarshal.GetReference(RoundConstants);
		StoreRoundInputVector128(words, Vector128.LoadUnsafe(ref roundConstant0, (uint)round), ref roundInput0);
	}

	[MethodImpl(MethodImplOptions.AggressiveInlining)]
	private static void StoreRoundInputVector128(Vector128<uint> words, Vector128<uint> roundConstants, ref uint roundInput0)
	{
		Vector128<uint> roundInput = words + roundConstants;
		roundInput.StoreUnsafe(ref roundInput0);
	}
}
