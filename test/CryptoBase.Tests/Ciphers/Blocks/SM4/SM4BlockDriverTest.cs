using CryptoBase.Ciphers.Blocks.SM4;
using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;

namespace CryptoBase.Tests.Ciphers.Blocks.SM4;

public class SM4BlockDriverTest
{
	[Test]
	[Arguments(4)]
	[Arguments(8)]
	[Arguments(16)]
	[Arguments(32)]
	[Arguments(64)]
	public async Task UsesFullBatchesAndTheSmallestTailWidth(int maximum)
	{
		Func<int, bool, bool> verify = maximum switch
		{
			4 => Verify<Kernel<int>>,
			8 => Verify<Kernel<long>>,
			16 => Verify<Kernel<Int128>>,
			32 => Verify<Kernel<Vector256<byte>>>,
			64 => Verify<Kernel<Vector512<byte>>>,
			_ => throw new ArgumentOutOfRangeException(nameof(maximum))
		};
		List<string> failures = [];

		for (int blocks = 0; blocks <= 130; ++blocks)
		{
			if (!verify(blocks, false))
			{
				failures.Add($"{blocks} blocks");
			}
		}

		if (!verify(1, true))
		{
			failures.Add("one block as a single block");
		}

		await Assert.That(failures).IsEmpty();
	}

	private static bool Verify<TKernel>(int blocks, bool singleBlock) where TKernel : struct, ISM4Kernel
	{
		int maximum = TKernel.MaxBlocks;
		int sourceOffset = blocks % 15 + 1;
		int destinationOffset = 16 - sourceOffset;
		byte[] input = TestUtils.CreateDeterministicSource(blocks * 16);
		byte[] source = TestUtils.CreateGuardedBuffer(sourceOffset, input.Length, maximum * 16 + 11);
		byte[] destination = TestUtils.CreateGuardedBuffer(destinationOffset, input.Length, maximum * 16 + 11);

		for (int block = 0; block < blocks; ++block)
		{
			BinaryPrimitives.WriteUInt32LittleEndian(input.AsSpan().Slice(block * 16), (uint)block);
			BinaryPrimitives.WriteUInt32LittleEndian(destination.AsSpan().Slice(destinationOffset + block * 16), (uint)block);
		}

		input.CopyTo(source, sourceOffset);
		uint[] recorded = new uint[2 + (blocks + 1) * 4];
		recorded[1] = (uint)blocks + 1;
		SM4BlockDriver<TKernel>.ProcessBlocks(ref recorded[0], source.AsSpan().Slice(sourceOffset, input.Length), destination.AsSpan().Slice(destinationOffset), singleBlock);

		List<uint> expected = [];
		int fullBatches = blocks / maximum;

		for (int batch = 0; batch < fullBatches; ++batch)
		{
			expected.AddRange([(uint)maximum, (uint)maximum, (uint)(batch * maximum), (uint)(batch * maximum)]);
		}

		int remaining = blocks % maximum;

		if (remaining > 0)
		{
			int width = 4;

			while (width < remaining)
			{
				width *= 2;
			}

			expected.AddRange([(uint)width, (uint)remaining, (uint)(blocks - remaining), (uint)(blocks - remaining)]);
		}

		return recorded[0] == (uint)(expected.Count / 4)
			&& recorded.AsSpan(2, expected.Count).SequenceEqual(CollectionsMarshal.AsSpan(expected))
			&& IsGuardedOutput(destination, destinationOffset, input)
			&& IsGuardedOutput(source, sourceOffset, input);
	}

	// The bytes at offset match expected, and every byte around them is still the sentinel.
	private static bool IsGuardedOutput(byte[] buffer, int offset, byte[] expected)
	{
		return buffer.AsSpan(offset, expected.Length).SequenceEqual(expected)
			&& !buffer.AsSpan(0, offset).ContainsAnyExcept(TestUtils.DestinationSentinel)
			&& !buffer.AsSpan(offset + expected.Length).ContainsAnyExcept(TestUtils.DestinationSentinel);
	}

	// Records each batch and copies it; the maximum width, in blocks, is the size of TWidth in bytes.
	private readonly struct Kernel<TWidth> : ISM4Kernel where TWidth : unmanaged
	{
		public static bool IsSupported => true;

		public static int MaxBlocks => Unsafe.SizeOf<TWidth>();

		public static void Process(int width, int count, ref uint rk, ref byte source, ref byte destination)
		{
			if (width < 4 || width > MaxBlocks || (width & width - 1) is not 0 || count < 1 || count > width)
			{
				throw new InvalidOperationException($"Invalid kernel batch: maximum={MaxBlocks}, width={width}, count={count}.");
			}

			if (rk >= Unsafe.Add(ref rk, 1))
			{
				throw new InvalidOperationException("The driver made more calls than there are input blocks.");
			}

			Span<uint> record = MemoryMarshal.CreateSpan(ref Unsafe.Add(ref rk, 2 + (int)rk * 4), 4);
			ReadOnlySpan<byte> input = MemoryMarshal.CreateReadOnlySpan(ref source, count * 16);
			Span<byte> output = MemoryMarshal.CreateSpan(ref destination, count * 16);
			record[0] = (uint)width;
			record[1] = (uint)count;
			record[2] = BinaryPrimitives.ReadUInt32LittleEndian(input);
			record[3] = BinaryPrimitives.ReadUInt32LittleEndian(output);
			input.CopyTo(output);
			++rk;
		}
	}
}
