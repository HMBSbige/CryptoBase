using CryptoBase.Ciphers.Blocks.SM4;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;
using static CryptoBase.Tests.TestUtils;

namespace CryptoBase.Tests.Ciphers.Blocks.SM4;

internal sealed class SM4KernelTest
{
	[Test]
	public async Task EveryKernelIsListed()
	{
		SkipUnlessJit();
		MethodInfo method = await Assert.That(typeof(SM4KernelTest).GetMethod(nameof(PartialAndFullBatchesMatchIndependentReference))).IsNotNull();
		await Assert.That(GenericTestTypes(method)).IsEquivalentTo(ImplementationsOf(typeof(ISM4Kernel)));
	}

	// Every width up to the widest the current instruction set supports, with every count of blocks up to the width.
	[Test]
	[GenerateGenericTest(typeof(SM4AesNI))]
	[GenerateGenericTest(typeof(SM4Gfni))]
	[GenerateGenericTest(typeof(SM4Neon))]
#if NET11_0_OR_GREATER
	[GenerateGenericTest(typeof(SM4Arm))]
#endif
	public async Task PartialAndFullBatchesMatchIndependentReference<TKernel>() where TKernel : struct, ISM4Kernel
	{
		Skip.Unless(TKernel.IsSupported, $"{typeof(TKernel).Name} is not supported here.");

		for (int width = 4; width <= TKernel.MaxBlocks; width *= 2)
		{
			Random random = new(0x534D3400 + width);

			for (int count = 1; count <= width; ++count)
			{
				for (int sample = 0; sample < 4; ++sample)
				{
					byte[] key = new byte[16];
					byte[] input = new byte[count * 16];
					random.NextBytes(key);
					random.NextBytes(input);
					uint[] roundKeys = new uint[32];
					SM4KeySchedule.InitRoundKeys(ref key[0], ref roundKeys[0]);
					int sourceOffset = sample * 7 % 15 + 1;
					int destinationOffset = 16 - sourceOffset;
					byte[] source = CreateGuardedBuffer(sourceOffset, input);
					byte[] destination = CreateGuardedBuffer(destinationOffset, input.Length);

					for (int direction = 0; direction < 2; ++direction)
					{
						byte[] expected = SM4Reference.Transform(key, input, direction is 1);
						PrepareDestination(destination);
						TKernel.Process(width, count, ref roundKeys[0], ref source[sourceOffset], ref destination[destinationOffset]);
						await AssertOutput(destination, destinationOffset, expected);
						await AssertOutput(source, sourceOffset, input);

						input.CopyTo(destination, destinationOffset);
						TKernel.Process(width, count, ref roundKeys[0], ref destination[destinationOffset], ref destination[destinationOffset]);
						await AssertOutput(destination, destinationOffset, expected);
						Array.Reverse(roundKeys);
					}
				}
			}
		}
	}

	// The vector S-boxes of the kernels; SM4Arm has none.
	public static IEnumerable<SboxCase> Sboxes()
	{
		yield return new SboxCase(nameof(SM4AesNI), SM4AesNI.IsSupported, static words => Substitute<Vector128<byte>>(words, SM4AesNI.Substitute));
		yield return new SboxCase(nameof(SM4Gfni), SM4Gfni.IsSupported, static words => Substitute<Vector128<byte>>(words, SM4Gfni.Substitute));
		yield return new SboxCase($"{nameof(SM4Gfni)} 256", SM4Gfni.IsSupported && Gfni.V256.IsSupported, static words => Substitute<Vector256<byte>>(words, SM4Gfni.Substitute));
		yield return new SboxCase($"{nameof(SM4Gfni)} 512", SM4Gfni.IsSupported && Gfni.V512.IsSupported, static words => Substitute<Vector512<byte>>(words, SM4Gfni.Substitute));
		yield return new SboxCase(nameof(SM4Neon), SM4Neon.IsSupported, static words => Substitute<Vector128<byte>>(words, SM4Neon.Substitute));
	}

	public sealed record SboxCase(string Name, bool IsSupported, Func<uint[], uint[]> Substitute) : IKernelCase
	{
		public override string ToString()
		{
			return Name;
		}
	}

	[Test]
	[MethodDataSource(nameof(Sboxes))]
	public async Task SboxCoversEveryByteValueInEveryPosition(SboxCase sbox)
	{
		SkipUnlessSupported(sbox);

		uint[] inputs = CreateSboxInputs();
		await Assert.That(sbox.Substitute(inputs)).IsEquivalentTo(inputs.Select(SM4Reference.Substitute), CollectionOrdering.Matching);
	}

	private static uint[] Substitute<TVector>(uint[] words, Func<TVector, TVector> substitute) where TVector : unmanaged
	{
		uint[] result = new uint[words.Length];
		ReadOnlySpan<TVector> source = MemoryMarshal.Cast<uint, TVector>(words);
		Span<TVector> destination = MemoryMarshal.Cast<uint, TVector>(result.AsSpan());

		for (int i = 0; i < source.Length; ++i)
		{
			destination[i] = substitute(source[i]);
		}

		return result;
	}

	private static uint[] CreateSboxInputs()
	{
		ReadOnlySpan<uint> backgrounds = [0, uint.MaxValue, 0xA55A3CC3, 0x10204080, 0x01234567, 0x89ABCDEF, 0x76543210, 0xFEDCBA98];
		uint[] inputs = new uint[4 * 256 * backgrounds.Length];

		for (int position = 0; position < 4; ++position)
		{
			for (uint value = 0; value < 256; ++value)
			{
				for (int lane = 0; lane < backgrounds.Length; ++lane)
				{
					// Distinct lane values expose byte-permutation errors.
					uint laneValue = value + (uint)lane * 17 & 255;
					inputs[(position * 256 + (int)value) * backgrounds.Length + lane] = backgrounds[lane] & ~(255u << position * 8) | laneValue << position * 8;
				}
			}
		}

		return inputs;
	}
}
