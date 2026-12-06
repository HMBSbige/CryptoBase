using CryptoBase.Abstractions.Hashes;
using CryptoBase.Hashes;
using CryptoBase.Hashes.Sha3;
using System.Text;
using static CryptoBase.Tests.TestUtils;

namespace CryptoBase.Tests.Hashes.Sha3;

// XofContractTest covers the IXof contract with this function name and customization string;
// these tests compare the output with independent oracles, cover cloning, and the equivalence with SHAKE when both strings are empty.
public class CShakeTest
{
	internal static readonly byte[] Name = "KMAC"u8.ToArray();
	internal static readonly byte[] Customization = "My Tagged Application"u8.ToArray();

	[Test]
	[MethodDataSource(typeof(Sp800_185Samples), nameof(Sp800_185Samples.CShake))]
	public async Task MatchesNistSamples(CShakeSample sample)
	{
		byte[] expected = Convert.FromHexString(sample.Output);
		byte[] customization = Encoding.ASCII.GetBytes(sample.Customization);

		if (sample.SecurityStrength is 128)
		{
			await VerifySample<CShake128Xof>(sample.Data, customization, expected);
		}
		else
		{
			await VerifySample<CShake256Xof>(sample.Data, customization, expected);
		}
	}

	// SP 800-185, Sec. 3.3: with an empty function name and customization string, cSHAKE is SHAKE.
	[Test]
	[GenerateGenericTest(typeof(CShake128Xof), typeof(Shake128Core))]
	[GenerateGenericTest(typeof(CShake256Xof), typeof(Shake256Core))]
	public async Task EmptyNameAndCustomizationGiveShake<T, TShake>() where T : class, IXof<T> where TShake : unmanaged, IXofCore<TShake>
	{
		int rate = XofContractTest.BlockLength<T>();

		foreach (int inputLength in (int[])[0, 1, rate - 1, rate, rate + 1, 3 * rate + 5])
		{
			byte[] source = CreateDeterministicSource(inputLength);

			// Below the rate, input and output each take one block, which one-shot hashing computes without a sponge.
			foreach (int outputLength in (int[])[1, 32, rate - 1, rate, rate + 1, 2 * rate + 3])
			{
				byte[] expected = KeccakReference.Sponge(source, rate, KeccakReference.ShakeDomainSeparator, outputLength);

				using T created = T.Create();
				created.Append(source);
				using T customized = Create<T>([], []);
				customized.Append(source);

				using (Assert.Multiple())
				{
					await AssertWrites(expected, destination => Xof<TShake>.HashData(source, destination));
					await AssertWrites(expected, destination => T.HashData(source, destination));
					await AssertWrites(expected, destination => HashData<T>([], [], source, destination));
					await AssertWrites(expected, created.Read);
					await AssertWrites(expected, customized.Read);
				}
			}
		}
	}

	// The prefix takes one block for short strings, and two for the pair of rate and rate - 8 bytes.
	// 2 + (3 + rate) + (3 + rate - 8) bytes end on the boundary.
	// The lengths of the last pair, 65536 bits and more, take three bytes to encode.
	[Test]
	[GenerateGenericTest(typeof(CShake128Xof))]
	[GenerateGenericTest(typeof(CShake256Xof))]
	public async Task MatchesReference<T>() where T : class, IXof<T>
	{
		int rate = XofContractTest.BlockLength<T>();
		int outputLength = 2 * rate + 3;
		(byte[] Name, byte[] Customization)[] pairs =
		[
			(Name, []),
			([], Customization),
			(Name, Customization),
			(CreateDeterministicSource(rate), CreateDeterministicSource(rate - 8)),
			(CreateDeterministicSource(8192), CreateDeterministicSource(8200))
		];

		foreach ((byte[] name, byte[] customization) in pairs)
		{
			foreach (int inputLength in (int[])[0, 1, rate - 1, rate, rate + 1, 3 * rate + 5])
			{
				byte[] source = CreateDeterministicSource(inputLength);
				byte[] expected = KeccakReference.CShake(source, rate, name, customization, outputLength);
				using T xof = Create<T>(name, customization);
				xof.Append(source);

				using (Assert.Multiple())
				{
					await AssertWrites(expected, destination => HashData<T>(name, customization, source, destination));
					await AssertWrites(expected, xof.GetCurrentHash);
					await AssertWrites(expected, xof.Read);
				}
			}
		}
	}

	[Test]
	[GenerateGenericTest(typeof(CShake128Xof))]
	[GenerateGenericTest(typeof(CShake256Xof))]
	public async Task CloneIsIndependent<T>() where T : class, IXof<T>
	{
		int rate = XofContractTest.BlockLength<T>();
		byte[] source = CreateDeterministicSource(rate + 32);
		byte[] expected = Output<T>(Concat(source, source), 3 * rate);
		using T xof = Create<T>(Name, Customization);
		xof.Append(source);

		using T absorbing = Clone(xof);
		absorbing.Append(source);
		await AssertWrites(expected, absorbing.GetCurrentHash);
		await AssertWrites(Output<T>(source, 3 * rate), xof.GetCurrentHash);

		xof.Append(source);
		byte[] actual = new byte[expected.Length];
		xof.Read(actual.AsSpan(0, rate + 2));
		T reading = Clone(xof);
		byte[] rest = new byte[expected.Length - (rate + 2)];
		xof.Read(rest);
		reading.Read(actual.AsSpan(rate + 2));

		using (Assert.Multiple())
		{
			await Assert.That(actual).IsEquivalentTo(expected, CollectionOrdering.Matching);
			await Assert.That(rest).IsEquivalentTo(expected.AsSpan(rate + 2).ToArray(), CollectionOrdering.Matching);
			await Assert.That(() => reading.Append(source)).ThrowsExactly<InvalidOperationException>();
		}

		// The clone keeps the function name and customization string through a reset.
		reading.Reset();
		reading.Append(source);
		await AssertWrites(Output<T>(source, rate + 1), reading.Read);

		reading.Dispose();
		await Assert.That(() => Clone(reading)).ThrowsExactly<ObjectDisposedException>();
	}

	// The prefix is absorbed before the output is written, so the destination may overlap the source.
	[Test]
	[GenerateGenericTest(typeof(CShake128Xof))]
	[GenerateGenericTest(typeof(CShake256Xof))]
	public async Task HashDataSupportsOverlappingSourceAndDestination<T>() where T : class, IXof<T>
	{
		int rate = XofContractTest.BlockLength<T>();

		// Without a function name or customization string, a short input and output take one block each.
		foreach ((byte[] name, byte[] customization, int inputLength, int outputLength) in new[] { (Name, Customization, rate + 9, 2 * rate + 1), ([], [], rate + 9, 2 * rate + 1), ([], [], rate - 1, rate) })
		{
			byte[] source = CreateDeterministicSource(inputLength);
			byte[] expected = KeccakReference.CShake(source, rate, name, customization, outputLength);

			await HashAlgorithmTestUtils.VerifyOverlappingHashData(source, expected, (input, output) =>
			{
				HashData<T>(name, customization, input, output.Slice(0, expected.Length));
				return expected.Length;
			});
		}
	}

	private static async Task VerifySample<T>(byte[] data, byte[] customization, byte[] expected) where T : class, IXof<T>
	{
		using T xof = Create<T>([], customization);
		xof.Append(data);

		using (Assert.Multiple())
		{
			await AssertWrites(expected, destination => HashData<T>([], customization, data, destination));
			await AssertWrites(expected, xof.Read);
		}
	}

	private static T Create<T>(ReadOnlySpan<byte> functionName, ReadOnlySpan<byte> customization) where T : class, IXof<T>
	{
		if (typeof(T) == typeof(CShake128Xof))
		{
			return (T)(object)CShake128Xof.Create(functionName, customization);
		}

		return typeof(T) == typeof(CShake256Xof) ? (T)(object)CShake256Xof.Create(functionName, customization) : throw new NotSupportedException(typeof(T).Name);
	}

	private static void HashData<T>(ReadOnlySpan<byte> functionName, ReadOnlySpan<byte> customization, ReadOnlySpan<byte> source, Span<byte> destination) where T : class, IXof<T>
	{
		if (typeof(T) == typeof(CShake128Xof))
		{
			CShake128Xof.HashData(functionName, customization, source, destination);
		}
		else if (typeof(T) == typeof(CShake256Xof))
		{
			CShake256Xof.HashData(functionName, customization, source, destination);
		}
		else
		{
			throw new NotSupportedException(typeof(T).Name);
		}
	}

	private static T Clone<T>(T xof) where T : class, IXof<T>
	{
		return xof switch
		{
			CShake128Xof cShake => (T)(object)cShake.Clone(),
			CShake256Xof cShake => (T)(object)cShake.Clone(),
			_ => throw new NotSupportedException(typeof(T).Name)
		};
	}

	// The output with the function name and customization string that the instances of these tests use.
	private static byte[] Output<T>(ReadOnlySpan<byte> source, int length) where T : class, IXof<T>
	{
		byte[] output = new byte[length];
		HashData<T>(Name, Customization, source, output);
		return output;
	}
}
