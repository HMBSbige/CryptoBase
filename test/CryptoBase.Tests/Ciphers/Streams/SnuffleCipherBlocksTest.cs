using CryptoBase.Ciphers.Streams;
using static CryptoBase.Tests.Ciphers.Streams.SnuffleCipherTestUtils;
using static CryptoBase.Tests.TestUtils;

namespace CryptoBase.Tests.Ciphers.Streams;

public class SnuffleCipherBlocksTest
{
	public static IEnumerable<int> BoundaryLengths()
	{
		yield return 0;

		int[] blockCounts = [.. Enumerable.Range(1, 17), 20, 24, 31, 32];
		foreach (int blocks in blockCounts)
		{
			int length = blocks * 64;
			yield return length - 1;
			yield return length;
			yield return length + 1;
		}

		yield return 8192;
	}

	[Test]
	[CombinedDataSources]
	public async Task UnalignedBulkAndSegmentedInPlacePreserveSurroundingBytes([MethodDataSource(typeof(SnuffleCipherTestUtils), nameof(CipherCases))] SnuffleCase cipher, [MethodDataSource(nameof(BoundaryLengths))] int length)
	{
		byte[] source = CreateDeterministicSource(length + 3);
		byte[] expected = new byte[length];
		ulong counter = cipher.MaxCounter is uint.MaxValue ? 7UL : 0x12345678FFFFFFF9;
		using SnuffleCipher byteWise = cipher.Create();
		SetCounter(byteWise, counter);

		for (int i = 0; i < length; ++i)
		{
			byteWise.Xor(source.AsSpan(i + 3, 1), expected.AsSpan(i, 1));
		}

		for (int mode = 0; mode < 3; ++mode)
		{
			using SnuffleCipher subject = cipher.Create();
			SetCounter(subject, counter);
			byte[] output = new byte[length + 80];
			PrepareDestination(output);

			if (mode is 0)
			{
				subject.Xor(source.AsSpan(3, length), output.AsSpan(7));
			}
			else
			{
				source.AsSpan(3, length).CopyTo(output.AsSpan(7));
				int offset = 0;

				while (offset < length)
				{
					int take = mode is 1 ? length : Math.Min(length - offset, offset is 0 ? 127 : 575);
					subject.Xor(output.AsSpan(offset + 7, take), output.AsSpan(offset + 7));
					offset += take;
				}
			}

			await AssertOutput(output, 7, expected);
		}
	}
}
