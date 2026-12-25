using CryptoBase.Hashes;
using CryptoBase.Hashes.Blake2;
using CryptoBase.Hashes.Sha2;
using System.Security.Cryptography;
using static CryptoBase.Tests.TestUtils;

namespace CryptoBase.Tests.Hashes;

public class PreferredHashTest
{
	[Test]
	[MatrixDataSource]
	public Task Sha256SupportsOverlappingBuffers([Matrix(55, 56, 65, 183, 184, 247, 248, 1025)] int length)
	{
		byte[] source = CreateDeterministicSource(length);
		return HashAlgorithmTestUtils.VerifyOverlappingHashData(source, SHA256.HashData(source), PreferredHash.HashData<Sha256Core>);
	}

	[Test]
	[Arguments(0)]
	[Arguments(256)]
	public async Task ShortDestinationStaysUnchanged(int length)
	{
		byte[] source = CreateDeterministicSource(length);
		byte[] destination = CreateDeterministicSource(Sha256Core.HashLength - 1);
		byte[] expected = (byte[])destination.Clone();
		await Assert.That(() => PreferredHash.HashData<Sha256Core>(source, destination)).Throws<ArgumentException>();
		await Assert.That(destination).IsEquivalentTo(expected, CollectionOrdering.Matching);
	}

	[Test]
	public Task AnotherHashOfTheSameLengthKeepsItsAlgorithm()
	{
		byte[] source = CreateDeterministicSource(256);
		byte[] expected = new byte[Blake2b256Core.HashLength];
		Blake2b256Core.HashData(source, expected);
		return HashAlgorithmTestUtils.VerifyOverlappingHashData(source, expected, PreferredHash.HashData<Blake2b256Core>);
	}
}
