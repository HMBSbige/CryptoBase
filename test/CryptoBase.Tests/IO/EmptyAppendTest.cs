using CryptoBase.Abstractions.Hashes;
using CryptoBase.Hashes;
using CryptoBase.Hashes.Blake2;
using CryptoBase.Hashes.Blake3;
using CryptoBase.Hashes.Crc32;
using CryptoBase.Hashes.MD5;
using CryptoBase.Hashes.Sha1;
using CryptoBase.Hashes.Sha2;
using CryptoBase.Hashes.Sha3;
using CryptoBase.Hashes.SM3;
using CryptoBase.Macs.Hmac;
using CryptoBase.Tests.Hashes.Blake3;
using System.Reflection;
using System.Runtime.CompilerServices;
using static CryptoBase.Tests.TestUtils;

namespace CryptoBase.Tests.IO;

/// <summary>
/// The stream extensions append an empty span to learn whether the algorithm has been disposed, so an empty append must not change any later output.
/// </summary>
public class EmptyAppendTest
{
	private const int Read = -1;
	private const int ReadAndReset = -2;

	// Lengths straddle 64- and 128-byte blocks, and the BLAKE3 chunk (1 KiB) and group (16 KiB); reads in between put BLAKE3 into chunk mode.
	private static readonly AppendSequence[] Sequences =
	[
		new(Read),
		new(1, Read),
		new(63, 1, Read, 64, Read, 65, Read),
		new(127, Read, 1, 129, ReadAndReset, 3, Read),
		new(100, Read, 10, Read, 70, Read, 1000, Read, 5000, Read),
		new(1023, Read, 1, Read, 1024, Read, 2049, Read),
		new(3000, Read, 16384 + 5, Read, 7, ReadAndReset, Read),
		new(16384, 16384, 1, Read, 2, Read, 40000, ReadAndReset, 1024, Read)
	];

	[Test]
	[Arguments(typeof(IHashCore<>), nameof(HashAlgorithmIgnoresEmptyAppend))]
	[Arguments(typeof(IHmacHashCore<>), nameof(HmacAlgorithmIgnoresEmptyAppend))]
	public async Task EveryHashCoreIsCovered(Type contract, string test)
	{
		SkipUnlessJit();

		MethodInfo method = await Assert.That(typeof(EmptyAppendTest).GetMethod(test)).IsNotNull();
		IEnumerable<Type> implementations = typeof(Sha256Core).Assembly.GetTypes().Where(type => type is { IsValueType: true, IsGenericTypeDefinition: false } && type.GetInterfaces().Any(i => i.IsGenericType && i.GetGenericTypeDefinition() == contract && i.GenericTypeArguments[0] == type));

		await Assert.That(GenericTestTypes(method)).IsEquivalentTo(implementations);
	}

	[Test]
	[GenerateGenericTest(typeof(Blake2b256Core))]
	[GenerateGenericTest(typeof(Blake2b512Core))]
	[GenerateGenericTest(typeof(Crc32CCore))]
	[GenerateGenericTest(typeof(Crc32Core))]
	[GenerateGenericTest(typeof(MD5Core))]
	[GenerateGenericTest(typeof(SM3Core))]
	[GenerateGenericTest(typeof(Sha1Core))]
	[GenerateGenericTest(typeof(Sha224Core))]
	[GenerateGenericTest(typeof(Sha256Core))]
	[GenerateGenericTest(typeof(Sha384Core))]
	[GenerateGenericTest(typeof(Sha512Core))]
	[GenerateGenericTest(typeof(Sha3_224Core))]
	[GenerateGenericTest(typeof(Sha3_256Core))]
	[GenerateGenericTest(typeof(Sha3_384Core))]
	[GenerateGenericTest(typeof(Sha3_512Core))]
	public async Task HashAlgorithmIgnoresEmptyAppend<TCore>() where TCore : unmanaged, IHashCore<TCore>
	{
		foreach (AppendSequence sequence in Sequences)
		{
			byte[] expected = sequence.RunHash<TCore>(false);
			byte[] actual = sequence.RunHash<TCore>(true);
			await Assert.That(actual).IsEquivalentTo(expected, CollectionOrdering.Matching);
		}
	}

	[Test]
	[GenerateGenericTest(typeof(Blake2b256Core))]
	[GenerateGenericTest(typeof(Blake2b512Core))]
	[GenerateGenericTest(typeof(MD5Core))]
	[GenerateGenericTest(typeof(SM3Core))]
	[GenerateGenericTest(typeof(Sha1Core))]
	[GenerateGenericTest(typeof(Sha224Core))]
	[GenerateGenericTest(typeof(Sha256Core))]
	[GenerateGenericTest(typeof(Sha384Core))]
	[GenerateGenericTest(typeof(Sha512Core))]
	[GenerateGenericTest(typeof(Sha3_224Core))]
	[GenerateGenericTest(typeof(Sha3_256Core))]
	[GenerateGenericTest(typeof(Sha3_384Core))]
	[GenerateGenericTest(typeof(Sha3_512Core))]
	[MatrixDataSource]
	public async Task HmacAlgorithmIgnoresEmptyAppend<TCore>([Matrix(0, 32, 200)] int keyLength) where TCore : unmanaged, IHmacHashCore<TCore>
	{
		byte[] key = CreateDeterministicSource(keyLength);

		foreach (AppendSequence sequence in Sequences)
		{
			byte[] expected = sequence.RunHmac<TCore>(key, false);
			byte[] actual = sequence.RunHmac<TCore>(key, true);
			await Assert.That(actual).IsEquivalentTo(expected, CollectionOrdering.Matching);
		}
	}

	[Test]
	[MatrixDataSource]
	public async Task Blake3IgnoresEmptyAppendInEveryState([Matrix] Blake3Mode mode)
	{
		bool sawChunkMode = false;
		bool sawGroupModeAfterRead = false;

		foreach (AppendSequence sequence in Sequences)
		{
			byte[] expected = RunBlake3(sequence, false);
			byte[] actual = RunBlake3(sequence, true);
			await Assert.That(actual).IsEquivalentTo(expected, CollectionOrdering.Matching);
		}

		// Proves that the operations reach both modes, so the empty appends above ran in each.
		using (Assert.Multiple())
		{
			await Assert.That(sawChunkMode).IsTrue();
			await Assert.That(sawGroupModeAfterRead).IsTrue();
		}

		byte[] RunBlake3(AppendSequence sequence, bool appendEmpty)
		{
			using Blake3HashAlgorithm hasher = Blake3TestUtils.CreateHasher(mode);
			IHashAlgorithm<Blake3HashAlgorithm> algorithm = hasher;
			bool afterRead = false;

			return sequence.Run(hasher.Append, algorithm.GetCurrentHash, algorithm.GetHashAndReset, Blake3HashAlgorithm.HashLength, appendEmpty, operation =>
			{
				bool isChunkMode = ChunkMode(hasher);
				sawChunkMode |= isChunkMode;
				sawGroupModeAfterRead |= afterRead && operation > 0 && !isChunkMode;
				afterRead = operation is Read;
			});
		}
	}

	[UnsafeAccessor(UnsafeAccessorKind.Field, Name = "_chunkMode")]
	private static extern ref bool ChunkMode(Blake3HashAlgorithm hasher);

	private sealed class AppendSequence(params int[] operations)
	{
		private readonly byte[] _source = CreateDeterministicSource(operations.Sum(static operation => Math.Max(operation, 0)));

		// All reads have the same length, including a final read after the last operation.
		private readonly int _readCount = operations.Count(static operation => operation is Read or ReadAndReset) + 1;

		public byte[] RunHash<TCore>(bool appendEmpty) where TCore : unmanaged, IHashCore<TCore>
		{
			using HashAlgorithm<TCore> hasher = HashAlgorithm<TCore>.Create();
			return Run(hasher.Append, hasher.GetCurrentHash, hasher.GetHashAndReset, HashAlgorithm<TCore>.HashLength, appendEmpty);
		}

		public byte[] RunHmac<TCore>(byte[] key, bool appendEmpty) where TCore : unmanaged, IHmacHashCore<TCore>
		{
			using HmacAlgorithm<TCore> mac = HmacAlgorithm<TCore>.Create(key);
			return Run(mac.Append, mac.GetCurrentMac, mac.GetMacAndReset, HmacAlgorithm<TCore>.MacLength, appendEmpty);
		}

		public byte[] Run(Action<ReadOnlySpan<byte>> append, Func<Span<byte>, int> getCurrent, Func<Span<byte>, int> getAndReset, int outputLength, bool appendEmpty, Action<int>? observe = null)
		{
			byte[] output = new byte[_readCount * outputLength];
			Span<byte> remaining = output;
			int offset = 0;

			foreach (int operation in operations)
			{
				if (appendEmpty)
				{
					append(ReadOnlySpan<byte>.Empty);
				}

				if (operation is Read or ReadAndReset)
				{
					Func<Span<byte>, int> write = operation is Read ? getCurrent : getAndReset;
					write(remaining.Slice(0, outputLength));
					remaining = remaining.Slice(outputLength);
				}
				else
				{
					append(_source.AsSpan(offset, operation));
					offset += operation;
				}

				if (appendEmpty)
				{
					append(ReadOnlySpan<byte>.Empty);
					observe?.Invoke(operation);
				}
			}

			getCurrent(remaining);
			return output;
		}
	}
}
