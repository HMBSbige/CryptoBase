using BenchmarkDotNet.Attributes;
using CryptoBase.Hashes;
using CryptoBase.Hashes.Sha2;
using CryptoBase.Platform;
using Org.BouncyCastle.Crypto.Digests;

namespace CryptoBase.Benchmark.Hashes.Sha2;

[MemoryDiagnoser]
public class Sha256Benchmark : BclAndBouncyCastleHashBenchmark<Sha256Core, BclSha256, Sha256Digest>
{
	protected override IReadOnlyList<int> Sizes { get; } = [.. HashBenchmarkSizes.Block64, 65, 183, 184, 247, 248];

	[Benchmark]
	public int Preferred()
	{
		return PreferredHash.HashData<Sha256Core>(Input, Hash);
	}

	[Benchmark]
	public int Platform()
	{
		return PlatformSha256.HashData(Input, Hash);
	}

	protected override void VerifyAdditionalCompetitors(ReadOnlySpan<byte> expected)
	{
		base.VerifyAdditionalCompetitors(expected);

		Platform();
		Verify(expected, Hash);
		Preferred();
		Verify(expected, Hash);
	}
}
