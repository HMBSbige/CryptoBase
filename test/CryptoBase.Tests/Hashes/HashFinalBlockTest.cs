using CryptoBase.Abstractions.Hashes;
using CryptoBase.Hashes;
using CryptoBase.Hashes.Blake3;
using CryptoBase.Hashes.Sha2;
using CryptoBase.Macs.Hmac;
using static CryptoBase.Tests.TestUtils;
using Bcl = System.Security.Cryptography;

namespace CryptoBase.Tests.Hashes;

public partial class HashCoreTest<T> where T : unmanaged, IHmacHashCore<T>
{
	[Test]
	public Task OneShotHashMatchesReferenceAtEveryLength()
	{
		return HashFinalBlockTest.VerifyHash<HashAlgorithm<T>>(Case.Hash);
	}

	[Test]
	public Task OneShotHmacMatchesReferenceAtEveryLength()
	{
		return VerifyHmac(32, HashFinalBlockTest.MaxLength, Enumerable.Range(0, HashFinalBlockTest.MaxLength + 1));
	}

	// The key only sets the inner and outer initial states, so every key length needs only the message lengths around the final block boundaries.
	[Test]
	[MatrixDataSource]
	public Task OneShotHmacMatchesReferenceAtEveryKeyLength([Matrix(0, 1, 31, 32, 63, 64, 65, 127, 128, 129, 200)] int keyLength)
	{
		return VerifyHmac(keyLength, 129, [0, 1, 55, 56, 63, 64, 65, 111, 112, 127, 128, 129]);
	}

	private static async Task VerifyHmac(int keyLength, int sourceLength, IEnumerable<int> lengths)
	{
		ReadOnlyMemory<byte> key = CreateDeterministicSource(keyLength + 1).AsMemory(1);
		byte[] source = CreateDeterministicSource(sourceLength);

		using (Assert.Multiple())
		{
			foreach (int length in lengths)
			{
				ReadOnlySpan<byte> message = source.AsSpan(0, length);
				byte[] mac = new byte[HmacAlgorithm<T>.MacLength];
				HmacAlgorithm<T>.Mac(key.Span, message, mac);
				await Assert.That(mac).IsEquivalentTo(Case.Mac(key.Span, message), CollectionOrdering.Matching).Because($"{length} bytes");
			}
		}
	}

	private static byte[] MacIncrementally(ReadOnlySpan<byte> key, ReadOnlySpan<byte> message)
	{
		using HmacAlgorithm<T> hmac = HmacAlgorithm<T>.Create(key);

		foreach (byte value in message)
		{
			hmac.Append([value]);
		}

		byte[] mac = new byte[HmacAlgorithm<T>.MacLength];
		hmac.GetMacAndReset(mac);
		return mac;
	}
}

public class HashFinalBlockTest
{
	internal const int MaxLength = 300;

	[Test]
	public Task Blake3MatchesReferenceAtEveryLength()
	{
		return VerifyHash<Blake3HashAlgorithm>(HashIncrementally<Blake3HashAlgorithm>);
	}

	[Test]
	[MatrixDataSource]
	public async Task Sha224AndSha256AllowOverlappingOutputAfterBlockPairs([Matrix(183, 184, 191, 192, 247, 248, 576)] int length)
	{
		byte[] source = new byte[length];
		new Random(length).NextBytes(source);
		await HashAlgorithmTestUtils.VerifyOverlappingHashData<Sha224Core>(source, HashIncrementally<HashAlgorithm<Sha224Core>>(source));
		await HashAlgorithmTestUtils.VerifyOverlappingHashData<Sha256Core>(source, Bcl.SHA256.HashData(source));
	}

	[Test]
	[MatrixDataSource]
	public async Task Sha384AndSha512AllowOverlappingOutputAfterBlockPairs([Matrix(367, 368, 383, 384, 495, 496, 1152)] int length)
	{
		byte[] source = new byte[length];
		new Random(length).NextBytes(source);
		await HashAlgorithmTestUtils.VerifyOverlappingHashData<Sha384Core>(source, Bcl.SHA384.HashData(source));
		await HashAlgorithmTestUtils.VerifyOverlappingHashData<Sha512Core>(source, Bcl.SHA512.HashData(source));
	}

	internal static async Task VerifyHash<T>(Func<ReadOnlySpan<byte>, byte[]> reference) where T : class, IHashAlgorithm<T>
	{
		byte[] source = CreateDeterministicSource(MaxLength);

		for (int length = 0; length <= MaxLength; ++length)
		{
			ReadOnlySpan<byte> message = source.AsSpan(0, length);
			byte[] digest = new byte[T.HashLength];
			T.HashData(message, digest);
			await Assert.That(digest).IsEquivalentTo(reference(message), CollectionOrdering.Matching).Because($"{length} bytes");
		}
	}

	// Appends one byte at a time so every block is compressed from the buffer rather than the one-shot multi-block path.
	internal static byte[] HashIncrementally<T>(ReadOnlySpan<byte> message) where T : class, IHashAlgorithm<T>
	{
		using T hash = T.Create();

		foreach (byte value in message)
		{
			hash.Append([value]);
		}

		byte[] digest = new byte[T.HashLength];
		hash.GetHashAndReset(digest);
		return digest;
	}
}
