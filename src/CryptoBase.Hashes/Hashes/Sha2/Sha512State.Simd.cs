namespace CryptoBase.Hashes.Sha2;

internal partial struct Sha512State
{
	// Each 128-bit lane expands two consecutive words of one block.
	// For a pair, the upper lane's round inputs are saved until the first block updates the hash state.
	private interface IMessageSchedule<TWords> where TWords : unmanaged
	{
		static abstract int Stride { get; }

		static abstract TWords Load(ref byte source, nuint offset);

		static abstract TWords Expand(TWords words0, TWords words1, TWords words4, TWords words5, TWords words7);

		Vector128<ulong> RoundInput(TWords words, Vector128<ulong> constants, nuint round);

		void Finish(ref Sha512State state);
	}

	private readonly struct SingleBlockSchedule : IMessageSchedule<Vector128<ulong>>
	{
		public static int Stride => BlockSizeInBytes;

		[MethodImpl(MethodImplOptions.AggressiveInlining)]
		public static Vector128<ulong> Load(ref byte source, nuint offset)
		{
			Vector128<byte> words = Vector128.LoadUnsafe(ref source, offset);
			if (AdvSimd.Arm64.IsSupported)
			{
				return AdvSimd.ReverseElement8(words.AsUInt64());
			}

			return Ssse3.Shuffle(words, Vector128.Create((byte)7, 6, 5, 4, 3, 2, 1, 0, 15, 14, 13, 12, 11, 10, 9, 8)).AsUInt64();
		}

		[MethodImpl(MethodImplOptions.AggressiveInlining)]
		public static Vector128<ulong> Expand(Vector128<ulong> words0, Vector128<ulong> words1, Vector128<ulong> words4, Vector128<ulong> words5, Vector128<ulong> words7)
		{
			Vector128<ulong> sigma0Input = AlignWords(words0, words1);
			Vector128<ulong> wordsMinus7 = AlignWords(words4, words5);
			Vector128<ulong> sigma0 = sigma0Input.RotateRightUInt64(1) ^ sigma0Input.RotateRightUInt64(8) ^ sigma0Input >>> 7;
			Vector128<ulong> sigma1 = words7.RotateRightUInt64(19) ^ words7.RotateRightUInt64(61) ^ words7 >>> 6;
			return words0 + wordsMinus7 + sigma0 + sigma1;
		}

		[MethodImpl(MethodImplOptions.AggressiveInlining)]
		private static Vector128<ulong> AlignWords(Vector128<ulong> low, Vector128<ulong> high)
		{
			return AdvSimd.Arm64.IsSupported ? AdvSimd.ExtractVector128(low, high, 1) : Ssse3.AlignRight(high, low, 8);
		}

		[MethodImpl(MethodImplOptions.AggressiveInlining)]
		public Vector128<ulong> RoundInput(Vector128<ulong> words, Vector128<ulong> constants, nuint round)
		{
			return words + constants;
		}

		public void Finish(ref Sha512State state)
		{
		}
	}

	[MethodImpl(MethodImplOptions.AggressiveOptimization)]
	private void ProcessVectorBlocks<TSchedule, TWords>(ReadOnlySpan<byte> source)
		where TSchedule : unmanaged, IMessageSchedule<TWords>
		where TWords : unmanaged
	{
		Debug.Assert(!source.IsEmpty && source.Length % TSchedule.Stride is 0);
		Unsafe.SkipInit(out TSchedule schedule);
		ref byte sourceRef = ref MemoryMarshal.GetReference(source);
		ref byte sourceEnd = ref Unsafe.Add(ref sourceRef, (nuint)source.Length);

		do
		{
			ref ulong roundConstant0 = ref MemoryMarshal.GetReference(RoundConstants);
			TWords words0 = TSchedule.Load(ref sourceRef, 0);
			TWords words1 = TSchedule.Load(ref sourceRef, 16);
			TWords words2 = TSchedule.Load(ref sourceRef, 32);
			TWords words3 = TSchedule.Load(ref sourceRef, 48);
			TWords words4 = TSchedule.Load(ref sourceRef, 64);
			TWords words5 = TSchedule.Load(ref sourceRef, 80);
			TWords words6 = TSchedule.Load(ref sourceRef, 96);
			TWords words7 = TSchedule.Load(ref sourceRef, 112);
			ulong a = _h0;
			ulong b = _h1;
			ulong c = _h2;
			ulong d = _h3;
			ulong e = _h4;
			ulong f = _h5;
			ulong g = _h6;
			ulong h = _h7;
			ulong sigma0Carry = 0;
			ulong bcXor = b ^ c;

			for (nuint round = 0; round < 64; round += 16)
			{
				Vector256<ulong> constants0 = Vector256.LoadUnsafe(ref roundConstant0, round);
				Vector256<ulong> constants1 = Vector256.LoadUnsafe(ref roundConstant0, round + 4);
				Vector256<ulong> constants2 = Vector256.LoadUnsafe(ref roundConstant0, round + 8);
				Vector256<ulong> constants3 = Vector256.LoadUnsafe(ref roundConstant0, round + 12);
				Vector128<ulong> roundInput = schedule.RoundInput(words0, constants0.GetLower(), round);
				words0 = TSchedule.Expand(words0, words1, words4, words5, words7);
				CompressTwoRounds(ref a, ref b, ref c, ref d, ref e, ref f, ref g, ref h, roundInput, ref sigma0Carry, ref bcXor);
				roundInput = schedule.RoundInput(words1, constants0.GetUpper(), round + 2);
				words1 = TSchedule.Expand(words1, words2, words5, words6, words0);
				CompressTwoRounds(ref g, ref h, ref a, ref b, ref c, ref d, ref e, ref f, roundInput, ref sigma0Carry, ref bcXor);
				roundInput = schedule.RoundInput(words2, constants1.GetLower(), round + 4);
				words2 = TSchedule.Expand(words2, words3, words6, words7, words1);
				CompressTwoRounds(ref e, ref f, ref g, ref h, ref a, ref b, ref c, ref d, roundInput, ref sigma0Carry, ref bcXor);
				roundInput = schedule.RoundInput(words3, constants1.GetUpper(), round + 6);
				words3 = TSchedule.Expand(words3, words4, words7, words0, words2);
				CompressTwoRounds(ref c, ref d, ref e, ref f, ref g, ref h, ref a, ref b, roundInput, ref sigma0Carry, ref bcXor);
				roundInput = schedule.RoundInput(words4, constants2.GetLower(), round + 8);
				words4 = TSchedule.Expand(words4, words5, words0, words1, words3);
				CompressTwoRounds(ref a, ref b, ref c, ref d, ref e, ref f, ref g, ref h, roundInput, ref sigma0Carry, ref bcXor);
				roundInput = schedule.RoundInput(words5, constants2.GetUpper(), round + 10);
				words5 = TSchedule.Expand(words5, words6, words1, words2, words4);
				CompressTwoRounds(ref g, ref h, ref a, ref b, ref c, ref d, ref e, ref f, roundInput, ref sigma0Carry, ref bcXor);
				roundInput = schedule.RoundInput(words6, constants3.GetLower(), round + 12);
				words6 = TSchedule.Expand(words6, words7, words2, words3, words5);
				CompressTwoRounds(ref e, ref f, ref g, ref h, ref a, ref b, ref c, ref d, roundInput, ref sigma0Carry, ref bcXor);
				roundInput = schedule.RoundInput(words7, constants3.GetUpper(), round + 14);
				words7 = TSchedule.Expand(words7, words0, words3, words4, words6);
				CompressTwoRounds(ref c, ref d, ref e, ref f, ref g, ref h, ref a, ref b, roundInput, ref sigma0Carry, ref bcXor);
			}

			Vector256<ulong> constants4 = Vector256.LoadUnsafe(ref roundConstant0, 64);
			Vector256<ulong> constants5 = Vector256.LoadUnsafe(ref roundConstant0, 68);
			Vector256<ulong> constants6 = Vector256.LoadUnsafe(ref roundConstant0, 72);
			Vector256<ulong> constants7 = Vector256.LoadUnsafe(ref roundConstant0, 76);
			CompressTwoRounds(ref a, ref b, ref c, ref d, ref e, ref f, ref g, ref h, schedule.RoundInput(words0, constants4.GetLower(), 64), ref sigma0Carry, ref bcXor);
			CompressTwoRounds(ref g, ref h, ref a, ref b, ref c, ref d, ref e, ref f, schedule.RoundInput(words1, constants4.GetUpper(), 66), ref sigma0Carry, ref bcXor);
			CompressTwoRounds(ref e, ref f, ref g, ref h, ref a, ref b, ref c, ref d, schedule.RoundInput(words2, constants5.GetLower(), 68), ref sigma0Carry, ref bcXor);
			CompressTwoRounds(ref c, ref d, ref e, ref f, ref g, ref h, ref a, ref b, schedule.RoundInput(words3, constants5.GetUpper(), 70), ref sigma0Carry, ref bcXor);
			CompressTwoRounds(ref a, ref b, ref c, ref d, ref e, ref f, ref g, ref h, schedule.RoundInput(words4, constants6.GetLower(), 72), ref sigma0Carry, ref bcXor);
			CompressTwoRounds(ref g, ref h, ref a, ref b, ref c, ref d, ref e, ref f, schedule.RoundInput(words5, constants6.GetUpper(), 74), ref sigma0Carry, ref bcXor);
			CompressTwoRounds(ref e, ref f, ref g, ref h, ref a, ref b, ref c, ref d, schedule.RoundInput(words6, constants7.GetLower(), 76), ref sigma0Carry, ref bcXor);
			CompressTwoRounds(ref c, ref d, ref e, ref f, ref g, ref h, ref a, ref b, schedule.RoundInput(words7, constants7.GetUpper(), 78), ref sigma0Carry, ref bcXor);
			a += sigma0Carry;

			AddToState(a, b, c, d, e, f, g, h);
			schedule.Finish(ref this);
			sourceRef = ref Unsafe.Add(ref sourceRef, (nuint)TSchedule.Stride);
		} while (Unsafe.IsAddressLessThan(ref sourceRef, ref sourceEnd));
	}
}
