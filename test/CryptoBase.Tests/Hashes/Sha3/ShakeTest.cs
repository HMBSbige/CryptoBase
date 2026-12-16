using CryptoBase.Abstractions.Hashes;
using CryptoBase.Hashes;
using CryptoBase.Hashes.Sha3;
using System.Security.Cryptography;
using static CryptoBase.Tests.TestUtils;

namespace CryptoBase.Tests.Hashes.Sha3;

public class ShakeTest
{
	// The FIPS 202 examples give 4096 bits of output for the empty message and for 200 bytes of 0xA3, whose bit string 11000101 is written LSB first:
	// https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/SHAKE128_Msg0.pdf, SHAKE256_Msg0.pdf, SHAKE128_Msg1600.pdf and SHAKE256_Msg1600.pdf.
	// The first and last 32 bytes stand for the whole output.
	[Test]
	[Arguments(128, 0, "7F9C2BA4E88F827D616045507605853ED73B8093F6EFBC88EB1A6EACFA66EF26", "43E41B45A653F2A5C4492C1ADD544512DDA2529833462B71A41A45BE97290B6F")]
	[Arguments(256, 0, "46B9DD2B0BA88D13233B3FEB743EEB243FCD52EA62B81B82B50C27646ED5762F", "AB0BAE316339894304E35877B0C28A9B1FD166C796B9CC258A064A8F57E27F2A")]
	[Arguments(128, 200, "131AB8D2B594946B9C81333F9BB6E0CE75C3B93104FA3469D3917457385DA037", "44C9FB359FD56AC0A9A75A743CFF6862F17D7259AB075216C0699511643B6439")]
	[Arguments(256, 200, "CD8A920ED141AA0407A22D59288652E9D9F1A7EE0C1E7C1CA699424DA84A904D", "6A1A9D7846436E4DCA5728B6F760EEF0CA92BF0BE5615E96959D767197A0BEEB")]
	public async Task MatchesFips202Examples(int securityStrength, int messageLength, string expectedHead, string expectedTail)
	{
		byte[] message = new byte[messageLength];
		message.AsSpan().Fill(0xA3);
		byte[] output = new byte[512];

		if (securityStrength is 128)
		{
			Xof<Shake128Core>.HashData(message, output);
		}
		else
		{
			Xof<Shake256Core>.HashData(message, output);
		}

		using (Assert.Multiple())
		{
			await Assert.That(output.AsMemory(0, 32)).IsEquivalentTo(Convert.FromHexString(expectedHead), CollectionOrdering.Matching);
			await Assert.That(output.AsMemory(output.Length - 32)).IsEquivalentTo(Convert.FromHexString(expectedTail), CollectionOrdering.Matching);
		}
	}
}

[InheritsTests]
[GenerateGenericTest(typeof(Shake128Core))]
[GenerateGenericTest(typeof(Shake256Core))]
public class ShakeTest<T>() : XofContractTest<Xof<T>>(ShakeTest<T>.Rate) where T : unmanaged, IXofCore<T>
{
	private const int MiB = 1024 * 1024;
	internal static int Rate => IsShake128 ? 168 : 136;

	private static readonly int[] OutputLengths = Sha3TestUtils.ShakeOutputLengths(Rate);
	private static bool IsShake128 => typeof(T) == typeof(Shake128Core);
	private static string PlatformName => IsShake128 ? nameof(Shake128) : nameof(Shake256);

	// Runs everywhere, so it covers the platforms without SHAKE, macOS among them.
	[Test]
	public async Task MatchesReference()
	{
		foreach (int inputLength in HashAlgorithmTestUtils.RateBlockAndPaddingLengths(Rate))
		{
			byte[] source = CreateDeterministicSource(inputLength);
			byte[] longExpected = KeccakReference.Sponge(source, Rate, KeccakReference.ShakeDomainSeparator, 4 * Rate + 5);

			// Shorter output is a prefix of longer output.
			foreach (int outputLength in OutputLengths)
			{
				await AssertWrites(longExpected.AsSpan(0, outputLength).ToArray(), destination => Xof<T>.HashData(source, destination));
			}

			await Assert.That(ReadIncrementally(source, longExpected.Length)).IsEquivalentTo(longExpected, CollectionOrdering.Matching);
		}
	}

	[Test]
	public async Task MatchesPlatformOneShot()
	{
		SkipUnlessPlatformSupports();

		foreach (int inputLength in (int[])[0, 1, Rate - 1, Rate, Rate + 1, 5 * Rate + 3, MiB])
		{
			byte[] source = CreateDeterministicSource(inputLength);

			foreach (int outputLength in OutputLengths)
			{
				byte[] expected = IsShake128 ? Shake128.HashData(source, outputLength) : Shake256.HashData(source, outputLength);
				byte[] actual = new byte[outputLength];
				Xof<T>.HashData(source, actual);
				await Assert.That(actual).IsEquivalentTo(expected, CollectionOrdering.Matching).Because($"{inputLength}-byte input, {outputLength}-byte output");
			}
		}
	}

	// Appends the same pieces on both sides, so each call boundary is compared with the platform's.
	[Test]
	public async Task MatchesPlatformIncrementally()
	{
		SkipUnlessPlatformSupports();
		byte[] source = CreateDeterministicSource(7 * Rate + 13);

		foreach (int[] pieceLengths in XofContractTest.PieceLengthPatterns(Rate))
		{
			using IDisposable platform = CreatePlatform(out Action<ReadOnlySpan<byte>> platformAppend, out _, out Action<Span<byte>> platformCurrent, out Action<Span<byte>> platformFinal);
			using Xof<T> xof = Xof<T>.Create();

			for (int round = 0; round < 2; ++round)
			{
				int offset = 0;

				for (int i = 0; offset < source.Length; ++i)
				{
					int length = Math.Min(pieceLengths[i % pieceLengths.Length], source.Length - offset);
					xof.Append(source.AsSpan(offset, length));
					platformAppend(source.AsSpan(offset, length));
					offset += length;
				}

				await AssertSameOutput(xof.GetCurrentHash, platformCurrent, 3 * Rate + 11);
				await AssertSameOutput(xof.GetHashAndReset, platformFinal, Rate + 1);
			}
		}
	}

	// Reads the same pieces on both sides, so each read boundary is compared with the platform's.
	[Test]
	public async Task MatchesPlatformReads()
	{
		SkipUnlessPlatformReads();
		byte[] source = CreateDeterministicSource(7 * Rate + 13);

		foreach (int[] pieceLengths in XofContractTest.PieceLengthPatterns(Rate))
		{
			using IDisposable platform = CreatePlatform(out Action<ReadOnlySpan<byte>> platformAppend, out Action<Span<byte>> platformRead, out _, out _);
			using Xof<T> xof = Xof<T>.Create();
			Action<Span<byte>> read = xof.Read;
			platformAppend(source);
			xof.Append(source);

			for (int i = 0, total = 0; total < 5 * Rate; ++i)
			{
				int length = pieceLengths[i % pieceLengths.Length];
				await AssertSameOutput(read, platformRead, length);
				total += length;
			}
		}
	}

	[Test]
	public async Task HashDataSupportsOverlappingSourceAndDestination()
	{
		// The short input and output take one block each, which one-shot hashing computes without a sponge.
		foreach ((int inputLength, int outputLength) in new[] { (Rate + 9, 2 * Rate + 1), (20, 32), (Rate - 1, Rate) })
		{
			byte[] source = CreateDeterministicSource(inputLength);
			byte[] expected = KeccakReference.Sponge(source, Rate, KeccakReference.ShakeDomainSeparator, outputLength);

			await HashAlgorithmTestUtils.VerifyOverlappingHashData(source, expected, (input, output) =>
			{
				Xof<T>.HashData(input, output.Slice(0, expected.Length));
				return expected.Length;
			});
		}
	}

	[Test]
	public async Task CloneCopiesInputAndReadPosition()
	{
		byte[] source = CreateDeterministicSource(200);
		byte[] expected = new byte[3 * Rate];
		Xof<T>.HashData(Concat(source, source), expected);

		using Xof<T> xof = Xof<T>.Create();
		xof.Append(source);

		using Xof<T> absorbing = xof.Clone();
		absorbing.Append(source);
		await AssertWrites(expected, absorbing.GetCurrentHash);

		xof.Append(source);
		byte[] actual = new byte[expected.Length];
		int offset = Rate + 2;
		xof.Read(actual.AsSpan(0, offset));
		Xof<T> reading = xof.Clone();
		byte[] rest = new byte[expected.Length - offset];
		xof.Read(rest);
		reading.Read(actual.AsSpan(offset));

		using (Assert.Multiple())
		{
			await Assert.That(actual).IsEquivalentTo(expected, CollectionOrdering.Matching);
			await Assert.That(rest).IsEquivalentTo(expected.AsSpan(offset).ToArray(), CollectionOrdering.Matching);
			await Assert.That(() => reading.Append(source)).ThrowsExactly<InvalidOperationException>();
		}

		reading.Dispose();
		await Assert.That(reading.Clone).ThrowsExactly<ObjectDisposedException>();
	}

	private static byte[] ReadIncrementally(byte[] source, int outputLength)
	{
		using Xof<T> xof = Xof<T>.Create();
		byte[] output = new byte[outputLength];
		uint state = (uint)source.Length;

		for (int offset = 0; offset < source.Length;)
		{
			state = state * 1664525U + 1013904223U;
			int length = Math.Min((int)(state % 300U), source.Length - offset);
			xof.Append(source.AsSpan(offset, length));
			offset += length;
		}

		for (int offset = 0; offset < outputLength;)
		{
			state = state * 1664525U + 1013904223U;
			int length = Math.Min((int)(state % 300U), outputLength - offset);
			xof.Read(output.AsSpan(offset, length));
			offset += length;
		}

		return output;
	}

	private static void SkipUnlessPlatformSupports()
	{
		if (!(IsShake128 ? Shake128.IsSupported : Shake256.IsSupported))
		{
			Skip.Test($"The platform lacks {PlatformName}.");
		}
	}

	// Reading in pieces needs EVP_DigestSqueeze, which OpenSSL added in 3.3.
	// With an older OpenSSL, Read throws PlatformNotSupportedException.
	private static void SkipUnlessPlatformReads()
	{
		SkipUnlessPlatformSupports();
		using IDisposable platform = CreatePlatform(out _, out Action<Span<byte>> read, out _, out _);

		try
		{
			read(new byte[1]);
		}
		catch (PlatformNotSupportedException)
		{
			Skip.Test($"The platform's {PlatformName} cannot read in pieces.");
		}
	}

	private static IDisposable CreatePlatform(out Action<ReadOnlySpan<byte>> append, out Action<Span<byte>> read, out Action<Span<byte>> current, out Action<Span<byte>> final)
	{
		if (IsShake128)
		{
			Shake128 shake = new();
			(append, read, current, final) = (shake.AppendData, shake.Read, shake.GetCurrentHash, shake.GetHashAndReset);
			return shake;
		}
		else
		{
			Shake256 shake = new();
			(append, read, current, final) = (shake.AppendData, shake.Read, shake.GetCurrentHash, shake.GetHashAndReset);
			return shake;
		}
	}

	private static async Task AssertSameOutput(Action<Span<byte>> actual, Action<Span<byte>> expected, int length)
	{
		byte[] expectedOutput = new byte[length];
		expected(expectedOutput);
		byte[] actualOutput = new byte[length];
		actual(actualOutput);
		await Assert.That(actualOutput).IsEquivalentTo(expectedOutput, CollectionOrdering.Matching);
	}
}
