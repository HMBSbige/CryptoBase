using CryptoBase.Hashes;
using CryptoBase.Hashes.SM3;
using System.Buffers.Binary;
using static CryptoBase.Tests.TestUtils;

namespace CryptoBase.Tests.Hashes.SM3;

public class SM3LanesTest
{
	// Around the carries of the counter bytes.
	// Each test adds the counter at which its longest key ends at uint.MaxValue.
	private static readonly uint[] Counters = [1, 0xF5, 0xFFF3, 0xFF_FFF1, 0x01FF_FFEF];

	private static readonly uint[] ExtremeWords = [0, uint.MaxValue, 0x8000_0000, 0x7FFF_FFFF, 0xAAAA_AAAA, 0x5555_5555, 1];

	private static readonly int[] ShortKeyLengths = [1, 31, 32, 33];

	private static readonly int[] GroupOffsets = [-33, -32, -1, 0, 1, 32, 33];

	[Test]
	public async Task EveryKernelIsListed()
	{
		SkipUnlessJit();
		await Assert.That(SM3LanesCase.All().Select(static kernel => kernel.KernelType)).IsEquivalentTo(ImplementationsOf(typeof(ISM3Lanes<>)));
	}

	// The reference that the kernels are checked against hashes as SM3Core does, around the padding of one and two blocks.
	[Test]
	public async Task ReferenceMatchesSM3Core()
	{
		using (Assert.Multiple())
		{
			for (int length = 0; length <= 200; ++length)
			{
				byte[] message = CreateDeterministicSource(length);
				byte[] hash = new byte[32];
				HashAlgorithm<SM3Core>.HashData(message, hash);
				await Assert.That(hash).IsEquivalentTo(SM3Reference.Hash(message), CollectionOrdering.Matching).Because($"{length} bytes");
			}
		}
	}

	// Every lane compresses a state and a block of its own, random or of extreme words, as the reference does.
	[Test]
	[MethodDataSource(typeof(SM3LanesCase), nameof(SM3LanesCase.All))]
	public async Task CompressMatchesReference(SM3LanesCase kernel)
	{
		SkipUnlessSupported(kernel);

		Random random = new(kernel.LaneCount);
		using (Assert.Multiple())
		{
			for (int trial = 0; trial < 64; ++trial)
			{
				Lanes group = new(kernel.LaneCount, trial, random);
				kernel.Compress(group.State, group.Block);
				await Assert.That(group.State).IsEquivalentTo(group.Expected, CollectionOrdering.Matching).Because($"trial {trial}");
			}
		}
	}

	// Compress of two groups, each with lanes of its own, as the reference does.
	[Test]
	[MethodDataSource(typeof(SM3LanesCase), nameof(SM3LanesCase.All))]
	public async Task CompressPairMatchesReference(SM3LanesCase kernel)
	{
		SkipUnlessSupported(kernel);

		Random random = new(2 * kernel.LaneCount);
		using (Assert.Multiple())
		{
			for (int trial = 0; trial < 64; ++trial)
			{
				Lanes group0 = new(kernel.LaneCount, trial, random);
				Lanes group1 = new(kernel.LaneCount, trial + 1, random);
				kernel.Compress(group0.State, group0.Block, group1.State, group1.Block);
				await Assert.That(group0.State).IsEquivalentTo(group0.Expected, CollectionOrdering.Matching).Because($"trial {trial}, group 0");
				await Assert.That(group1.State).IsEquivalentTo(group1.Expected, CollectionOrdering.Matching).Because($"trial {trial}, group 1");
			}
		}
	}

	// SM3(prefix ‖ ct) for each counter, for a prefix of every length mod 64, with whole blocks before it or not.
	// Keys run from part of a block to more than four groups of lanes: passes of two groups, or of one where Write takes them one at a time, then the rest.
	[Test]
	[MethodDataSource(typeof(SM3LanesCase), nameof(SM3LanesCase.All))]
	public async Task WriteMatchesSingleBlocks(SM3LanesCase kernel)
	{
		SkipUnlessSupported(kernel);

		int lanes = kernel.LaneCount;
		int maxBlocks = 4 * lanes + 2;
		int groupLength = 32 * lanes;
		int[] lengths = [.. ShortKeyLengths.Concat(Enumerable.Range(1, 4).SelectMany(groups => GroupOffsets.Select(offset => groups * groupLength + offset))).Append(32 * maxBlocks).Where(static length => length > 0).Distinct()];
		List<string> failures = [];

		foreach (int prefixLength in Enumerable.Range(0, 128).Append(703))
		{
			byte[] prefix = CreateDeterministicSource(prefixLength);
			byte[] message = new byte[prefixLength + sizeof(uint)];
			prefix.CopyTo(message, 0);
			SM3Core.Initialize(out SM3Core core);
			core.Append(prefix);

			foreach (uint counter in Counters.Append(uint.MaxValue - (uint)maxBlocks + 1))
			{
				byte[] expected = new byte[32 * maxBlocks];

				for (int i = 0; i < maxBlocks; ++i)
				{
					BinaryPrimitives.WriteUInt32BigEndian(message.AsSpan(prefixLength), counter + (uint)i);
					HashAlgorithm<SM3Core>.HashData(message, expected.AsSpan(32 * i, 32));
				}

				foreach (int length in lengths)
				{
					byte[] output = CreateGuardedBuffer(0, length, 5);
					kernel.Write(in core, counter, output.AsSpan(0, length));

					if (!output.AsSpan(0, length).SequenceEqual(expected.AsSpan(0, length)) || output.AsSpan(length).ContainsAnyExcept(DestinationSentinel))
					{
						failures.Add($"prefix of {prefixLength} bytes, counter {counter:X}, {length} bytes");
					}
				}
			}
		}

		await Assert.That(failures).IsEmpty();
	}

	// Interleave the inputs and the per-lane reference outputs in the kernels' word-major order.
	private sealed class Lanes
	{
		public Lanes(int count, int trial, Random random)
		{
			State = new uint[8 * count];
			Block = new uint[16 * count];
			Expected = new uint[8 * count];

			for (int lane = 0; lane < count; ++lane)
			{
				// The kind of input varies with the lane as well as the trial, so that neighbouring lanes differ.
				int kind = (trial + 3 * lane) % 4;
				uint[] state = Words(8, (kind & 1) is not 0, trial + lane, random);
				uint[] block = Words(16, (kind & 2) is not 0, 2 * trial + lane, random);
				Interleave(state, State, lane);
				Interleave(block, Block, lane);
				SM3Reference.Compress(state, block);
				Interleave(state, Expected, lane);
			}

			void Interleave(uint[] words, uint[] destination, int lane)
			{
				for (int j = 0; j < words.Length; ++j)
				{
					destination[j * count + lane] = words[j];
				}
			}
		}

		public uint[] State { get; }

		public uint[] Block { get; }

		public uint[] Expected { get; }

		private static uint[] Words(int count, bool extreme, int seed, Random random)
		{
			uint[] words = new uint[count];

			for (int i = 0; i < count; ++i)
			{
				words[i] = extreme ? ExtremeWords[(seed + i * (seed % 3 + 1)) % ExtremeWords.Length] : (uint)random.NextInt64(1L << 32);
			}

			return words;
		}
	}
}
