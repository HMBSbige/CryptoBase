namespace CryptoBase.Hashes.Sha2;

internal partial struct Sha512State
{
	private struct BlockPairSchedule : IMessageSchedule<Vector256<ulong>>
	{
#pragma warning disable CS0649
		private Sha512Schedule _secondBlock;
#pragma warning restore CS0649

		public static int Stride => 2 * BlockSizeInBytes;

		[MethodImpl(MethodImplOptions.AggressiveInlining)]
		public static Vector256<ulong> Load(ref byte source, nuint offset)
		{
			Vector256<byte> words = Vector256.Create(Vector128.LoadUnsafe(ref source, offset), Vector128.LoadUnsafe(ref source, BlockSizeInBytes + offset));
			return words.ReverseEndianness64().AsUInt64();
		}

		[MethodImpl(MethodImplOptions.AggressiveInlining)]
		public static Vector256<ulong> Expand(Vector256<ulong> words0, Vector256<ulong> words1, Vector256<ulong> words4, Vector256<ulong> words5, Vector256<ulong> words7)
		{
			Vector256<ulong> sigma0Input = Avx2.AlignRight(words1, words0, 8);
			Vector256<ulong> wordsMinus7 = Avx2.AlignRight(words5, words4, 8);
			Vector256<ulong> sigma0 = sigma0Input.RotateRightUInt64(1) ^ sigma0Input.RotateRightUInt64(8) ^ sigma0Input >>> 7;
			Vector256<ulong> sigma1 = words7.RotateRightUInt64(19) ^ words7.RotateRightUInt64(61) ^ words7 >>> 6;
			return words0 + wordsMinus7 + sigma0 + sigma1;
		}

		[MethodImpl(MethodImplOptions.AggressiveInlining)]
		public Vector128<ulong> RoundInput(Vector256<ulong> words, Vector128<ulong> constants, nuint round)
		{
			Vector256<ulong> roundInput = words + Vector256.Create(constants);
			roundInput.GetUpper().StoreUnsafe(ref _secondBlock[0], round);
			return roundInput.GetLower();
		}

		[MethodImpl(MethodImplOptions.AggressiveInlining)]
		public void Finish(ref Sha512State state)
		{
			state.CompressRoundInputs(ref _secondBlock[0]);
		}
	}

	[MethodImpl(MethodImplOptions.AggressiveInlining)]
	private void CompressRoundInputs(ref ulong roundInput0)
	{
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

		for (nuint i = 0; i < 80; i += 8)
		{
			CompressEightRounds(ref a, ref b, ref c, ref d, ref e, ref f, ref g, ref h, ref Unsafe.Add(ref roundInput0, i), ref sigma0Carry, ref bcXor);
		}

		a += sigma0Carry;

		AddToState(a, b, c, d, e, f, g, h);
	}

	[MethodImpl(MethodImplOptions.AggressiveInlining)]
	private static void CompressEightRounds(ref ulong a, ref ulong b, ref ulong c, ref ulong d, ref ulong e, ref ulong f, ref ulong g, ref ulong h, ref ulong word0, ref ulong sigma0Carry, ref ulong bcXor)
	{
		CompressDeferredRound(ref a, ref b, ref d, ref e, ref f, ref g, ref h, word0, ref sigma0Carry, ref bcXor);
		CompressDeferredRound(ref h, ref a, ref c, ref d, ref e, ref f, ref g, Unsafe.Add(ref word0, 1), ref sigma0Carry, ref bcXor);
		CompressDeferredRound(ref g, ref h, ref b, ref c, ref d, ref e, ref f, Unsafe.Add(ref word0, 2), ref sigma0Carry, ref bcXor);
		CompressDeferredRound(ref f, ref g, ref a, ref b, ref c, ref d, ref e, Unsafe.Add(ref word0, 3), ref sigma0Carry, ref bcXor);
		CompressDeferredRound(ref e, ref f, ref h, ref a, ref b, ref c, ref d, Unsafe.Add(ref word0, 4), ref sigma0Carry, ref bcXor);
		CompressDeferredRound(ref d, ref e, ref g, ref h, ref a, ref b, ref c, Unsafe.Add(ref word0, 5), ref sigma0Carry, ref bcXor);
		CompressDeferredRound(ref c, ref d, ref f, ref g, ref h, ref a, ref b, Unsafe.Add(ref word0, 6), ref sigma0Carry, ref bcXor);
		CompressDeferredRound(ref b, ref c, ref e, ref f, ref g, ref h, ref a, Unsafe.Add(ref word0, 7), ref sigma0Carry, ref bcXor);
	}
}
