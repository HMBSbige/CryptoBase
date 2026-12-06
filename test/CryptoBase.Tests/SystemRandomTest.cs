using CryptoBase.Internal;

namespace CryptoBase.Tests;

public class SystemRandomTest
{
	[Test]
	public async Task UsesGetRandomOnLinux()
	{
		await Assert.That(SystemRandom.UsesGetRandom).IsEqualTo(OperatingSystem.IsLinux()).Because("Linux CI must exercise getrandom rather than silently fall back");
	}

	// A random byte is zero with probability 2^-8, so 16 fills that all leave it zero mean it is left unfilled.
	[Test]
	public async Task FillWritesShortBuffers()
	{
		SystemRandom.Fill([]);
		byte[] value = new byte[1];
		int fills = 0;

		while (value[0] is 0 && fills < 16)
		{
			SystemRandom.Fill(value);
			++fills;
		}

		await Assert.That(value[0]).IsNotEqualTo((byte)0);
	}

	[Test]
	[Arguments(32)]
	[Arguments(257)]
	[Arguments(1024 * 1024)]
	public async Task FillProducesRandomBytes(int length)
	{
		byte[] first = new byte[length];
		byte[] second = new byte[length];

		SystemRandom.Fill(first);
		SystemRandom.Fill(second);

		// A zero 32-byte block happens with probability 2^-256, so one means the buffer was left unfilled.
		// The last block ends at the end of the buffer, so it takes in a tail shorter than a block.
		List<string> zeroBlocks = [];

		for (int block = 0; block * 32 < length; ++block)
		{
			int offset = Math.Min(block * 32, length - 32);

			if (!first.AsSpan(offset, 32).ContainsAnyExcept((byte)0))
			{
				zeroBlocks.Add($"first at {offset}");
			}

			if (!second.AsSpan(offset, 32).ContainsAnyExcept((byte)0))
			{
				zeroBlocks.Add($"second at {offset}");
			}
		}

		await Assert.That(zeroBlocks).IsEmpty();
		await Assert.That(first).IsNotEquivalentTo(second, CollectionOrdering.Matching);
	}
}
