using CryptoBase.Abstractions.Hashes;
using CryptoBase.Hashes;
using CryptoBase.Hashes.Blake2;
using CryptoBase.Hashes.MD5;
using CryptoBase.Hashes.Sha1;
using CryptoBase.Hashes.Sha2;
using CryptoBase.Hashes.Sha3;
using CryptoBase.Hashes.SM3;
using CryptoBase.Tests.Hashes.Blake2;
using CryptoBase.Tests.Hashes.Sha2;
using CryptoBase.Tests.Hashes.Sha3;
using CryptoBase.Tests.Hashes.SM3;
using System.Security.Cryptography;
using static CryptoBase.Tests.Hashes.HashAlgorithmTestUtils;
using BclMD5 = System.Security.Cryptography.MD5;

namespace CryptoBase.Tests.Hashes;

// Checks each core against the platform where it has the hash, the known digests of the core's test class where it has not, and SHA-3 against Sha3TestUtils.Hash.
[GenerateGenericTest(typeof(MD5Core))]
[GenerateGenericTest(typeof(Sha1Core))]
[GenerateGenericTest(typeof(Sha224Core))]
[GenerateGenericTest(typeof(Sha256Core))]
[GenerateGenericTest(typeof(Sha384Core))]
[GenerateGenericTest(typeof(Sha512Core))]
[GenerateGenericTest(typeof(SM3Core))]
[GenerateGenericTest(typeof(Blake2b256Core))]
[GenerateGenericTest(typeof(Blake2b512Core))]
[GenerateGenericTest(typeof(Sha3_224Core))]
[GenerateGenericTest(typeof(Sha3_256Core))]
[GenerateGenericTest(typeof(Sha3_384Core))]
[GenerateGenericTest(typeof(Sha3_512Core))]
public partial class HashCoreTest<T> where T : unmanaged, IHmacHashCore<T>
{
	private sealed record HashCase(int BlockSize, IEnumerable<int> BoundaryLengths, Func<byte[], byte[]> Oracle, Func<ReadOnlySpan<byte>, byte[]> Hash, Func<ReadOnlySpan<byte>, ReadOnlySpan<byte>, byte[]> Mac);

	private static readonly HashCase Case = default(T) switch
	{
		MD5Core => PlatformCase(64, BclMD5.HashData, HMACMD5.HashData),
		Sha1Core => PlatformCase(64, SHA1.HashData, HMACSHA1.HashData),
		Sha224Core => KnownCase(64, Sha224Test.BoundaryVectors),
		Sha256Core => PlatformCase(64, SHA256.HashData, HMACSHA256.HashData),
		Sha384Core => PlatformCase(128, SHA384.HashData, HMACSHA384.HashData),
		Sha512Core => PlatformCase(128, SHA512.HashData, HMACSHA512.HashData),
		SM3Core => KnownCase(64, SM3Test.BoundaryVectors),
		Blake2b256Core => KnownCase(128, Blake2b256Test.BoundaryVectors),
		Blake2b512Core => KnownCase(128, Blake2b512Test.BoundaryVectors),
		Sha3_224Core => Sha3Case(28),
		Sha3_256Core => Sha3Case(32, SHA3_256.IsSupported ? SHA3_256.HashData : null, HMACSHA3_256.IsSupported ? HMACSHA3_256.HashData : null),
		Sha3_384Core => Sha3Case(48, SHA3_384.IsSupported ? SHA3_384.HashData : null, HMACSHA3_384.IsSupported ? HMACSHA3_384.HashData : null),
		Sha3_512Core => Sha3Case(64, SHA3_512.IsSupported ? SHA3_512.HashData : null, HMACSHA3_512.IsSupported ? HMACSHA3_512.HashData : null),
		_ => throw new NotSupportedException(typeof(T).Name)
	};

	public static IEnumerable<int> BlockBoundaryLengths => Case.BoundaryLengths;

	public static IEnumerable<(int, int, int)> IncrementalBatchCases => HashIncrementalBatchCases(Case.BlockSize);

	[Test]
	public Task HashDataRejectsShortDestinationWithoutWriting()
	{
		return HashAlgorithmTest.VerifyShortHashDataDestination<HashAlgorithm<T>>();
	}

	[Test]
	[MethodDataSource(nameof(BlockBoundaryLengths))]
	public Task BlockBoundaries(int length)
	{
		return VerifyBoundary<T>(length, Case.Oracle);
	}

	[Test]
	[MethodDataSource(nameof(IncrementalBatchCases))]
	public Task IncrementalBlockBatches(int length, int sourceOffset, int blockSize)
	{
		return VerifyIncrementalBlockBatch<T>(length, sourceOffset, blockSize, Case.Oracle);
	}

	[Test]
	[CombinedDataSources]
	public Task InputIsUnchanged([MethodDataSource(typeof(HashAlgorithmTestUtils), nameof(InputIntegrityLengths))] int length, [Arguments(1, 7)] int offset)
	{
		return VerifyInputIsUnchanged<T>(length, offset);
	}

	private static HashCase PlatformCase(int blockSize, Func<ReadOnlySpan<byte>, byte[]> hash, Func<ReadOnlySpan<byte>, ReadOnlySpan<byte>, byte[]> mac)
	{
		return new(blockSize, BlockAndPaddingLengths(blockSize), source => hash(source), hash, mac);
	}

	// The vectors also cover the lengths of IncrementalBatchCases.
	private static HashCase KnownCase(int blockSize, IEnumerable<(int Length, string ExpectedHex)> vectors)
	{
		(int Length, string ExpectedHex)[] known = [.. vectors];
		return new(blockSize, known.Select(static vector => vector.Length), source => GetKnownDigest(source, known), HashFinalBlockTest.HashIncrementally<HashAlgorithm<T>>, MacIncrementally);
	}

	private static HashCase Sha3Case(int hashLength, Func<ReadOnlySpan<byte>, byte[]>? hash = null, Func<ReadOnlySpan<byte>, ReadOnlySpan<byte>, byte[]>? mac = null)
	{
		int rate = KeccakReference.Sha3Rate(hashLength);
		return new(rate, RateBlockAndPaddingLengths(rate), source => Sha3TestUtils.Hash(hashLength, source), hash ?? HashFinalBlockTest.HashIncrementally<HashAlgorithm<T>>, mac ?? MacIncrementally);
	}
}

public class HashCoreTest
{
	[Test]
	public async Task DefaultHashDataUsesIncrementalCore()
	{
		byte[] destination = new byte[3];
		int written = HashAlgorithm<SumHashCore>.HashData([3, 5], destination);

		using (Assert.Multiple())
		{
			await Assert.That(written).IsEqualTo(SumHashCore.HashLength);
			await Assert.That(destination).IsEquivalentTo((byte[])[9, 2, 0], CollectionOrdering.Matching);
		}
	}

	[Test]
	public Task DefaultHashDataRejectsShortDestinationWithoutWriting()
	{
		return HashAlgorithmTest.VerifyShortHashDataDestination<HashAlgorithm<SumHashCore>>();
	}

	private struct SumHashCore : IHashCore<SumHashCore>
	{
		private byte _sum;
		private byte _length;

		public static int HashLength => 2;

		public static void Initialize(out SumHashCore core)
		{
			core = new SumHashCore { _sum = 1 };
		}

		public void Append(ReadOnlySpan<byte> source)
		{
			foreach (byte value in source)
			{
				_sum += value;
			}

			_length += (byte)source.Length;
		}

		public readonly void Finalize(Span<byte> destination)
		{
			ArgumentOutOfRangeException.ThrowIfLessThan(destination.Length, HashLength, nameof(destination));
			destination[0] = _sum;
			destination[1] = _length;
		}
	}
}
