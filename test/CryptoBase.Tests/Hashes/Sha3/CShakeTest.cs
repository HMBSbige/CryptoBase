using CryptoBase.Abstractions.Hashes;
using CryptoBase.Hashes;
using CryptoBase.Hashes.Sha3;
using System.Text;
using static CryptoBase.Tests.TestUtils;

namespace CryptoBase.Tests.Hashes.Sha3;

[InheritsTests]
public sealed class CShake128Test() : CShakeTest<CShake128Xof, Shake128Core>(CShake128Xof.Create, CShake128Xof.HashData, static xof => xof.Clone());

[InheritsTests]
public sealed class CShake256Test() : CShakeTest<CShake256Xof, Shake256Core>(CShake256Xof.Create, CShake256Xof.HashData, static xof => xof.Clone());

// The IXof contract runs with a function name and customization string, which every operation must keep.
[InheritsTests]
public abstract class CShakeTest<T, TShake>(Func<ReadOnlySpan<byte>, ReadOnlySpan<byte>, T> create, Action<ReadOnlySpan<byte>, ReadOnlySpan<byte>, ReadOnlySpan<byte>, Span<byte>> hashData, Func<T, T> clone) : XofContractTest<T>(ShakeTest<TShake>.Rate) where T : class, IXof<T> where TShake : unmanaged, IXofCore<TShake>
{
	private static readonly byte[] Name = "KMAC"u8.ToArray();
	private static readonly byte[] Customization = "My Tagged Application"u8.ToArray();

	protected override T Create()
	{
		return create(Name, Customization);
	}

	protected override void HashData(ReadOnlySpan<byte> source, Span<byte> destination)
	{
		hashData(Name, Customization, source, destination);
	}

	public static IEnumerable<CShakeSample> Samples => Sp800_185Samples.CShake.Where(static sample => sample.Rate == ShakeTest<TShake>.Rate);

	[Test]
	[MethodDataSource(nameof(Samples))]
	public async Task MatchesNistSamples(CShakeSample sample)
	{
		byte[] expected = Convert.FromHexString(sample.Output);
		byte[] customization = Encoding.ASCII.GetBytes(sample.Customization);
		using T xof = create([], customization);
		xof.Append(sample.Data);

		using (Assert.Multiple())
		{
			await AssertWrites(expected, destination => hashData([], customization, sample.Data, destination));
			await AssertWrites(expected, xof.Read);
		}
	}

	// SP 800-185, Sec. 3.3: with an empty function name and customization string, cSHAKE is SHAKE.
	[Test]
	public async Task EmptyNameAndCustomizationGiveShake()
	{
		int rate = ShakeTest<TShake>.Rate;

		foreach (int inputLength in (int[])[0, 1, rate - 1, rate, rate + 1, 3 * rate + 5])
		{
			byte[] source = CreateDeterministicSource(inputLength);

			// Below the rate, input and output each take one block, which one-shot hashing computes without a sponge.
			foreach (int outputLength in (int[])[1, 32, rate - 1, rate, rate + 1, 2 * rate + 3])
			{
				byte[] expected = KeccakReference.Sponge(source, rate, KeccakReference.ShakeDomainSeparator, outputLength);

				using T created = T.Create();
				created.Append(source);
				using T customized = create([], []);
				customized.Append(source);

				using (Assert.Multiple())
				{
					await AssertWrites(expected, destination => Xof<TShake>.HashData(source, destination));
					await AssertWrites(expected, destination => T.HashData(source, destination));
					await AssertWrites(expected, destination => hashData([], [], source, destination));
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
	public async Task MatchesReference()
	{
		int rate = ShakeTest<TShake>.Rate;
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
				using T xof = create(name, customization);
				xof.Append(source);

				using (Assert.Multiple())
				{
					await AssertWrites(expected, destination => hashData(name, customization, source, destination));
					await AssertWrites(expected, xof.GetCurrentHash);
					await AssertWrites(expected, xof.Read);
				}
			}
		}
	}

	[Test]
	public async Task CloneIsIndependent()
	{
		int rate = ShakeTest<TShake>.Rate;
		byte[] source = CreateDeterministicSource(rate + 32);
		byte[] expected = Output(Concat(source, source), 3 * rate);
		using T xof = Create();
		xof.Append(source);

		using T absorbing = clone(xof);
		absorbing.Append(source);
		await AssertWrites(expected, absorbing.GetCurrentHash);
		await AssertWrites(Output(source, 3 * rate), xof.GetCurrentHash);

		xof.Append(source);
		byte[] actual = new byte[expected.Length];
		xof.Read(actual.AsSpan(0, rate + 2));
		T reading = clone(xof);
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
		await AssertWrites(Output(source, rate + 1), reading.Read);

		reading.Dispose();
		await Assert.That(() => clone(reading)).ThrowsExactly<ObjectDisposedException>();
	}

	// The prefix is absorbed before the output is written, so the destination may overlap the source.
	[Test]
	public async Task HashDataSupportsOverlappingSourceAndDestination()
	{
		int rate = ShakeTest<TShake>.Rate;

		// Without a function name or customization string, a short input and output take one block each.
		foreach ((byte[] name, byte[] customization, int inputLength, int outputLength) in new[] { (Name, Customization, rate + 9, 2 * rate + 1), ([], [], rate + 9, 2 * rate + 1), ([], [], rate - 1, rate) })
		{
			byte[] source = CreateDeterministicSource(inputLength);
			byte[] expected = KeccakReference.CShake(source, rate, name, customization, outputLength);

			await HashAlgorithmTestUtils.VerifyOverlappingHashData(source, expected, (input, output) =>
			{
				hashData(name, customization, input, output.Slice(0, expected.Length));
				return expected.Length;
			});
		}
	}
}
