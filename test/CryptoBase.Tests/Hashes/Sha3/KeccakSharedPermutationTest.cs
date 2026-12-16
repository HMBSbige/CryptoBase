using CryptoBase.Hashes.Sha3;
using static CryptoBase.Tests.TestUtils;

namespace CryptoBase.Tests.Hashes.Sha3;

// Sponges sharing permutations, with a sponge of another rate or in the free lanes of a batch, against KeccakSponge alone.
public class KeccakSharedPermutationTest
{
	// Guests only take lanes the streams leave free, so a batch takes as many streams as it would without them.
	[Test]
	public async Task GuestsTakeNoStreams()
	{
		byte[] prefix = CreateDeterministicSource(KeccakBatchSponge<KeccakRate168>.ShortPrefixLength);
		ushort[] suffixes = Sha3TestUtils.Suffixes(KeccakP1600Batch.MaxLanes, sizeof(ushort));

		using (Assert.Multiple())
		{
			for (int streams = 1; streams <= 20; ++streams)
			{
				KeccakBatchSponge<KeccakRate168> alone = default;
				alone.ResetWithGuests(streams, 0, prefix, suffixes, sizeof(ushort), KeccakReference.ShakeDomainSeparator);

				for (int guests = 0; guests <= 8; ++guests)
				{
					KeccakBatchSponge<KeccakRate168> batch = default;
					batch.ResetWithGuests(streams, guests, prefix, suffixes, sizeof(ushort), KeccakReference.ShakeDomainSeparator);

					await Assert.That(batch.Count).IsEqualTo(alone.Count).Because($"{streams} streams with {guests} guests");
					await Assert.That(batch.FreeLanes).IsGreaterThanOrEqualTo(Math.Min(guests, KeccakP1600Batch.MaxLanes - batch.Count)).Because($"{streams} streams with {guests} guests");
				}
			}
		}
	}
}

[GenerateGenericTest(typeof(KeccakRate72))]
[GenerateGenericTest(typeof(KeccakRate104))]
[GenerateGenericTest(typeof(KeccakRate136))]
[GenerateGenericTest(typeof(KeccakRate144))]
[GenerateGenericTest(typeof(KeccakRate168))]
internal sealed class KeccakSharedPermutationTest<TRate> where TRate : IKeccakRate
{
	private const int Blocks = 3;

	// A prefix first, as J takes z, so that the message starts mid-block.
	// The input ends before, at and after a block boundary.
	[Test]
	[MatrixDataSource]
	public async Task BlockwiseAbsorptionMatchesAbsorb([Matrix<byte>(KeccakReference.Sha3DomainSeparator, KeccakReference.ShakeDomainSeparator)] byte domainSeparator)
	{
		int rate = TRate.RateInBytes;
		int outputLength = 2 * rate + 3;

		foreach (int prefixLength in (int[])[0, 1, 32, rate - 1])
		{
			foreach (int messageLength in (int[])[0, 1, rate - prefixLength - 1, rate - prefixLength, rate - prefixLength + 1, 2 * rate, 3 * rate + 5])
			{
				byte[] input = CreateDeterministicSource(prefixLength + messageLength);
				byte[] expected = Sha3TestUtils.AbsorbPadAndSqueeze<TRate>(input, domainSeparator, outputLength);
				int permutations = input.Length / rate + 1;

				for (int steps = 0; steps <= permutations; ++steps)
				{
					byte[] actual = new byte[outputLength];
					(int taken, bool awaited) = AbsorbInSteps(input, prefixLength, steps, domainSeparator, actual);

					using (Assert.Multiple())
					{
						await Assert.That(awaited).IsTrue();
						await Assert.That(taken).IsEqualTo(steps).Because($"permutations of a {prefixLength} + {messageLength}-byte input");
						await Assert.That(actual).IsEquivalentTo(expected, CollectionOrdering.Matching).Because($"{prefixLength} + {messageLength}-byte input, {steps} steps");
					}
				}
			}
		}
	}

	private static (int Taken, bool Awaited) AbsorbInSteps(byte[] input, int prefixLength, int steps, byte domainSeparator, byte[] output)
	{
		KeccakSponge<TRate> sponge = default;
		sponge.Absorb(input.AsSpan(0, prefixLength));
		ReadOnlySpan<byte> message = input.AsSpan(prefixLength);
		int absorbed = 0;
		int taken = 0;
		bool awaited = true;

		for (; taken < steps && !sponge.IsSqueezing; ++taken)
		{
			absorbed += sponge.AbsorbBlock(message.Slice(absorbed), domainSeparator);
			awaited &= sponge.AwaitsPermutation;
			sponge.Permute();
		}

		Finish(ref sponge, message, absorbed, output, 0, domainSeparator);
		return (taken, awaited);
	}

	// Two messages of different lengths, so that one sponge goes on squeezing blocks beside the other's absorption.
	[Test]
	[GenerateGenericTest(typeof(KeccakRate72))]
	[GenerateGenericTest(typeof(KeccakRate104))]
	[GenerateGenericTest(typeof(KeccakRate136))]
	[GenerateGenericTest(typeof(KeccakRate144))]
	[GenerateGenericTest(typeof(KeccakRate168))]
	public async Task PairedPermutationsMatchSeparateSponges<TSecond>() where TSecond : IKeccakRate
	{
		int outputLength = 3 * Math.Max(TRate.RateInBytes, TSecond.RateInBytes) + 5;
		(int, int, int)[] cases = [(64, 1120, 1), (0, 33, 2), (500, 34, 4), (2 * TRate.RateInBytes, 2 * TSecond.RateInBytes - 1, 3)];

		foreach ((int firstLength, int secondLength, int pairs) in cases)
		{
			byte[] firstMessage = CreateDeterministicSource(firstLength);
			byte[] secondMessage = CreateDeterministicSource(secondLength + 1).AsSpan(1).ToArray();
			(byte[] firstOutput, byte[] secondOutput) = Pair<TSecond>(firstMessage, secondMessage, pairs, outputLength);

			using (Assert.Multiple())
			{
				await Assert.That(firstOutput).IsEquivalentTo(Sha3TestUtils.AbsorbPadAndSqueeze<TRate>(firstMessage, KeccakReference.Sha3DomainSeparator, outputLength), CollectionOrdering.Matching).Because($"{firstLength}-byte message beside {secondLength} bytes, {pairs} pairs");
				await Assert.That(secondOutput).IsEquivalentTo(Sha3TestUtils.AbsorbPadAndSqueeze<TSecond>(secondMessage, KeccakReference.ShakeDomainSeparator, outputLength), CollectionOrdering.Matching).Because($"{secondLength}-byte message beside {firstLength} bytes, {pairs} pairs");
			}
		}
	}

	private static (byte[] First, byte[] Second) Pair<TSecond>(byte[] firstMessage, byte[] secondMessage, int pairs, int outputLength) where TSecond : IKeccakRate
	{
		byte[] firstOutput = new byte[outputLength];
		byte[] secondOutput = new byte[outputLength];
		KeccakSponge<TRate> first = default;
		KeccakSponge<TSecond> second = default;
		int firstAbsorbed = 0, secondAbsorbed = 0, firstSqueezed = 0, secondSqueezed = 0;

		for (int i = 0; i < pairs; ++i)
		{
			Step(ref first, firstMessage, ref firstAbsorbed, firstOutput, ref firstSqueezed, KeccakReference.Sha3DomainSeparator);
			Step(ref second, secondMessage, ref secondAbsorbed, secondOutput, ref secondSqueezed, KeccakReference.ShakeDomainSeparator);
			KeccakP1600Batch.Permute(ref first, ref second);
		}

		Finish(ref first, firstMessage, firstAbsorbed, firstOutput, firstSqueezed, KeccakReference.Sha3DomainSeparator);
		Finish(ref second, secondMessage, secondAbsorbed, secondOutput, secondSqueezed, KeccakReference.ShakeDomainSeparator);
		return (firstOutput, secondOutput);
	}

	// Guests of their own rate and lengths, at times more than the free lanes, beside batches seeded as in ML-KEM and ML-DSA.
	// Zero lets ResetWithGuests choose. The other values force a kernel, whose lanes past the streams are free.
	[Test]
	[GenerateGenericTest(typeof(KeccakRate72))]
	[GenerateGenericTest(typeof(KeccakRate104))]
	[GenerateGenericTest(typeof(KeccakRate136))]
	[GenerateGenericTest(typeof(KeccakRate144))]
	[GenerateGenericTest(typeof(KeccakRate168))]
	[MatrixDataSource]
	public async Task GuestsMatchSeparateSponges<TGuest>([Matrix(0, 1, 2, 4, 8)] int lanes) where TGuest : IKeccakRate
	{
		if (lanes is not 0)
		{
			SkipUnlessSupported(KeccakP1600KernelCase.For(lanes));
		}

		int rate = TRate.RateInBytes;
		int outputLength = Blocks * rate + 9;
		int guestOutputLength = (Blocks + 1) * TGuest.RateInBytes + 1;
		(int Streams, int GuestCount, int PrefixLength, int SuffixLength)[] cases = [(1, 1, 32, 2), (2, 3, 32, 1), (3, 1, 64, 1), (5, 4, 64, 2), (7, 2, 32, 2), (6, 9, 64, 2)];

		// The suffix needs a row of its own before the last row of the rate.
		foreach ((int streams, int guestCount, int prefixLength, int suffixLength) in cases.Where(c => c.PrefixLength < rate - sizeof(ulong)))
		{
			int groupLanes = lanes is 0 ? KeccakP1600Batch.ChooseLanes(streams + guestCount) : lanes;
			int count = Math.Min(streams, groupLanes);
			byte[] prefix = CreateDeterministicSource(prefixLength);
			ushort[] suffixes = Sha3TestUtils.Suffixes(count, suffixLength);
			byte[][] guestMessages = [.. Enumerable.Range(0, guestCount).Select(static i => CreateDeterministicSource(i * 151 % 400))];
			(byte[] outputs, byte[][] guestOutputs, int actualCount) = Host<TGuest>(lanes, streams, prefix, suffixes, suffixLength, guestMessages, outputLength, guestOutputLength);

			using (Assert.Multiple())
			{
				await Assert.That(actualCount).IsEqualTo(count);

				for (int j = 0; j < count; ++j)
				{
					byte[] expected = Sha3TestUtils.AbsorbPadAndSqueeze<TRate>(Sha3TestUtils.SeededInput(prefix, suffixes[j], suffixLength), KeccakReference.ShakeDomainSeparator, outputLength);
					await Assert.That(outputs.AsMemory(j * outputLength, outputLength)).IsEquivalentTo(expected, CollectionOrdering.Matching).Because($"stream {j} of {count} with {guestCount} guests in {groupLanes} lanes");
				}

				for (int i = 0; i < guestCount; ++i)
				{
					byte[] expected = Sha3TestUtils.AbsorbPadAndSqueeze<TGuest>(guestMessages[i], KeccakReference.Sha3DomainSeparator, guestOutputLength);
					await Assert.That(guestOutputs[i]).IsEquivalentTo(expected, CollectionOrdering.Matching).Because($"guest {i} of {guestCount} beside {count} streams in {groupLanes} lanes");
				}
			}
		}
	}

	private static (byte[] Outputs, byte[][] GuestOutputs, int Count) Host<TGuest>(int lanes, int streams, byte[] prefix, ushort[] suffixes, int suffixLength, byte[][] guestMessages, int outputLength, int guestOutputLength) where TGuest : IKeccakRate
	{
		int rate = TRate.RateInBytes;
		int guestCount = guestMessages.Length;
		byte[][] guestOutputs = [.. guestMessages.Select(_ => new byte[guestOutputLength])];
		int[] absorbed = new int[guestCount];
		int[] squeezed = new int[guestCount];
		KeccakSponge<TGuest>[] guests = new KeccakSponge<TGuest>[guestCount];
		KeccakBatchSponge<TRate> batch = default;

		if (lanes is 0)
		{
			batch.ResetWithGuests(streams, guestCount, prefix, suffixes, suffixLength, KeccakReference.ShakeDomainSeparator);
		}
		else
		{
			batch.Reset(streams, lanes, prefix, suffixes, suffixLength, KeccakReference.ShakeDomainSeparator);
		}

		byte[] outputs = new byte[batch.Count * outputLength];

		for (int block = 0; block < Blocks; ++block)
		{
			for (int i = 0; i < guestCount; ++i)
			{
				Step(ref guests[i], guestMessages[i], ref absorbed[i], guestOutputs[i], ref squeezed[i], KeccakReference.Sha3DomainSeparator);
			}

			batch.Permute(guests.AsSpan());
			batch.Squeeze(outputs, block * rate, rate);
		}

		// The rest of the output crosses into a block that Squeeze permutes for alone.
		batch.Squeeze(outputs, Blocks * rate, outputLength - Blocks * rate);

		for (int i = 0; i < guestCount; ++i)
		{
			Finish(ref guests[i], guestMessages[i], absorbed[i], guestOutputs[i], squeezed[i], KeccakReference.Sha3DomainSeparator);
		}

		return (outputs, guestOutputs, batch.Count);
	}

	// Takes every permutation offered: the next block of the message while absorbing, else a whole block of output.
	private static void Step<T>(ref KeccakSponge<T> sponge, ReadOnlySpan<byte> message, ref int absorbed, Span<byte> output, ref int squeezed, byte domainSeparator) where T : IKeccakRate
	{
		if (sponge.IsSqueezing)
		{
			sponge.Squeeze(output.Slice(squeezed, T.RateInBytes));
			squeezed += T.RateInBytes;
		}
		else
		{
			absorbed += sponge.AbsorbBlock(message.Slice(absorbed), domainSeparator);
		}
	}

	private static void Finish<T>(ref KeccakSponge<T> sponge, ReadOnlySpan<byte> message, int absorbed, Span<byte> output, int squeezed, byte domainSeparator) where T : IKeccakRate
	{
		if (!sponge.IsSqueezing)
		{
			sponge.Absorb(message.Slice(absorbed));
			sponge.Pad(domainSeparator);
		}

		sponge.Squeeze(output.Slice(squeezed));
	}
}
