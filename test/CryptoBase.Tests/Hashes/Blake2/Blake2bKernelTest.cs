using CryptoBase.Hashes.Blake2;
using static CryptoBase.Tests.TestUtils;

namespace CryptoBase.Tests.Hashes.Blake2;

public class Blake2bKernelTest
{
	private const int BlockSize = 128;

	private static readonly int[] BlockCounts = [1, 2, 3, 5];

	private static readonly UInt128[] Counters =
	[
		BlockSize,
		1000 * BlockSize + 77,
		ulong.MaxValue - BlockSize + 1,
		ulong.MaxValue - 2 * BlockSize + 3,
		ulong.MaxValue,
		new(1, 0),
		new(0x8000_0000_0000_0000, 0x0123_4567_89AB_CDEF),
		UInt128.MaxValue - 2 * BlockSize + 1
	];

	private static readonly ulong[] FinalFlags = [0, ulong.MaxValue];

	[Test]
	public async Task EveryKernelIsListed()
	{
		await Assert.That(Blake2bKernelCase.All().Select(static kernel => kernel.KernelType)).IsEquivalentTo(ImplementationsOf(typeof(IBlake2bKernel)));
	}

	[Test]
	[MethodDataSource(typeof(Blake2bKernelCase), nameof(Blake2bKernelCase.All))]
	public async Task MatchesReference(Blake2bKernelCase kernel)
	{
		SkipUnlessSupported(kernel);

		List<string> failures = [];

		foreach (int blockCount in BlockCounts)
		{
			byte[] buffer = CreateDeterministicSource(blockCount * BlockSize + 1);
			ReadOnlySpan<byte> unalignedBlocks = buffer.AsSpan(1);

			foreach (UInt128 counter in Counters)
			{
				foreach (ulong finalFlag in FinalFlags)
				{
					ulong[] expected = CreateState(blockCount, counter, finalFlag);
					ulong[] actual = (ulong[])expected.Clone();

					for (int i = 0; i < blockCount; ++i)
					{
						Blake2bReference.Compress(expected, unalignedBlocks.Slice(i * BlockSize, BlockSize), counter + (uint)(i * BlockSize), finalFlag);
					}

					kernel.Compress(actual, unalignedBlocks, counter, finalFlag);

					if (!actual.AsSpan().SequenceEqual(expected))
					{
						failures.Add($"{blockCount} blocks, counter {counter:X}, final flag {finalFlag:X}");
					}
				}
			}
		}

		await Assert.That(failures).IsEmpty();
	}

	private static ulong[] CreateState(int blockCount, UInt128 counter, ulong finalFlag)
	{
		ulong[] state = new ulong[8];
		ulong seed = (ulong)counter ^ (ulong)(counter >> 64) * 0x9E3779B97F4A7C15UL ^ finalFlag ^ (ulong)blockCount;

		for (int i = 0; i < state.Length; ++i)
		{
			seed = seed * 6364136223846793005UL + 1442695040888963407UL;
			state[i] = seed;
		}

		return state;
	}
}
