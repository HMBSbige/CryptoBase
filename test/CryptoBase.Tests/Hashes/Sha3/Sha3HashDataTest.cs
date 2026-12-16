using CryptoBase.Abstractions.Hashes;
using CryptoBase.Hashes.Sha3;
using static CryptoBase.Tests.Hashes.HashAlgorithmTestUtils;
using static CryptoBase.Tests.TestUtils;

namespace CryptoBase.Tests.Hashes.Sha3;

[GenerateGenericTest(typeof(Sha3_224Core))]
[GenerateGenericTest(typeof(Sha3_256Core))]
[GenerateGenericTest(typeof(Sha3_384Core))]
[GenerateGenericTest(typeof(Sha3_512Core))]
public class Sha3HashDataTest<T> where T : unmanaged, IHashCore<T>
{
	// Inputs below the rate take one block, which one-shot hashing computes without a sponge.
	// From the rate on, the sponge takes over.
	public static IEnumerable<int> OverlapLengths()
	{
		int rate = KeccakReference.Sha3Rate(T.HashLength);
		return [1, 20, 32, 64, rate - 1, rate, rate + 1];
	}

	[Test]
	[MethodDataSource(nameof(OverlapLengths))]
	public Task SupportsOverlappingSourceAndDestination(int length)
	{
		byte[] source = CreateDeterministicSource(length);
		return VerifyOverlappingHashData<T>(source, KeccakReference.Sha3(source, T.HashLength));
	}
}
