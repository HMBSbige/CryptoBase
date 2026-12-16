using System.Numerics;
using static CryptoBase.Tests.EllipticCurves.ECTestUtils;
using static CryptoBase.Tests.TestUtils;

namespace CryptoBase.Tests.EllipticCurves;

[MethodDataSource(typeof(CurveCase), nameof(CurveCase.Curves))]
public class ECKeyTest(CurveCase curve)
{
	private const int Iterations = 4;

	[Test]
	public async Task ImportPrivateKeyTakesOneToNMinusOne()
	{
		ECReference reference = curve.Reference;
		BigInteger n = curve.Order;
		List<string> failures = [];

		foreach (BigInteger d in (BigInteger[])[1, 2, n - 2, n - 1, 1 + ECReference.RandomBelow(new Random(1), n - 1)])
		{
			KeyCase key = curve.NewKey();
			byte[] source = curve.EncodeScalar(d);

			if (!key.TryImportPrivateKey(source) || !key.HasPrivateKey || !key.HasPublicKey)
			{
				failures.Add($"{d:X} was rejected");
				continue;
			}

			CurvePoint q = reference.PublicKey(d);

			if (key.PrivateScalar != d || key.PublicPoint != q || !key.ExportPrivateKey().AsSpan().SequenceEqual(source) || !key.ExportPublicKey().AsSpan().SequenceEqual(curve.EncodePoint(q)))
			{
				failures.Add($"{d:X} gave {key.PrivateScalar:X} and {Show(key.PublicPoint)}");
			}
		}

		await Assert.That(failures).IsEmpty();
	}

	[Test]
	public async Task ImportPrivateKeyRejectsEverythingElse()
	{
		BigInteger n = curve.Order;
		int length = curve.ScalarLength;
		List<(string Name, byte[] Source)> cases =
		[
			("0", curve.EncodeScalar(0)),
			("n", curve.EncodeScalar(n)),
			("n + 1", curve.EncodeScalar(n + 1)),
			("all 0xFF", [.. Enumerable.Repeat((byte)0xFF, length)]),
			("empty", []),
		];

		foreach (int wrongLength in (int[])[1, length - 1, length + 1])
		{
			cases.Add(($"1 in {wrongLength} bytes", CurveCase.EncodeInteger(1, wrongLength)));
		}

		using (Assert.Multiple())
		{
			foreach ((string name, byte[] source) in cases)
			{
				KeyCase key = curve.NewKey();
				key.GenerateKey();
				await Assert.That(key.TryImportPrivateKey(source)).IsFalse().Because(name);
				await AssertCleared(key, name);
			}
		}
	}

	[Test]
	public async Task GenerateKeyDrawsAgainOutsideTheRange()
	{
		BigInteger n = curve.Order;
		int length = curve.ScalarLength;
		BigInteger d = n / 3;
		byte[] withHighBits = curve.EncodeScalar(d);
		withHighBits[0] |= (byte)~(0xFF >> 8 * length - curve.ScalarBitLength);
		Queue<byte[]> candidates = new([curve.EncodeScalar(0), curve.EncodeScalar(n), [.. Enumerable.Repeat((byte)0xFF, length)], withHighBits, curve.EncodeScalar(1)]);
		List<int> lengths = [];
		KeyCase key = curve.NewKey();

		key.GenerateKey(destination =>
		{
			lengths.Add(destination.Length);
			candidates.Dequeue().CopyTo(destination);
		});

		using (Assert.Multiple())
		{
			await Assert.That(lengths).IsEquivalentTo([length, length, length, length], CollectionOrdering.Matching);
			await Assert.That(key.PrivateScalar).IsEqualTo(d);
			await Assert.That(key.PublicPoint).IsEqualTo(curve.Reference.PublicKey(d));
		}
	}

	[Test]
	public async Task GenerateKeyKeepsTheKeyWhenFillThrows()
	{
		KeyCase generated = curve.NewKey();
		generated.GenerateKey();

		foreach (KeyCase key in (KeyCase[])[generated, curve.NewKey()])
		{
			byte[] storage = key.Storage();
			int calls = 0;

			using (Assert.Multiple())
			{
				await Assert.That(() => key.GenerateKey(destination =>
				{
					if (calls++ > 0)
					{
						throw new InvalidOperationException();
					}

					destination.Clear();
				})).ThrowsExactly<InvalidOperationException>();
				await Assert.That(calls).IsEqualTo(2);
				await Assert.That(key.Storage()).IsEquivalentTo(storage, CollectionOrdering.Matching);
			}
		}
	}

	[Test]
	public async Task GenerateKeyGivesAKeyPair()
	{
		HashSet<BigInteger> privateKeys = [];

		for (int i = 0; i < Iterations; ++i)
		{
			KeyCase key = curve.NewKey();
			key.GenerateKey();
			BigInteger d = key.PrivateScalar;

			using (Assert.Multiple())
			{
				await Assert.That(key.HasPrivateKey).IsTrue();
				await Assert.That(key.HasPublicKey).IsTrue();
				await Assert.That(d).IsGreaterThan(0).And.IsLessThan(curve.Order);
				await Assert.That(key.PublicPoint).IsEqualTo(curve.Reference.PublicKey(d));
				await Assert.That(privateKeys.Add(d)).IsTrue();
			}
		}
	}

	[Test]
	public async Task ExportedKeysImportAgain()
	{
		KeyCase key = curve.NewKey();
		key.GenerateKey();
		byte[] publicKey = key.ExportPublicKey();
		KeyCase fromPrivateKey = curve.NewKey();
		KeyCase fromPublicKey = curve.NewKey();

		using (Assert.Multiple())
		{
			await Assert.That(fromPrivateKey.TryImportPrivateKey(key.ExportPrivateKey())).IsTrue();
			await Assert.That(fromPrivateKey.ExportPublicKey()).IsEquivalentTo(publicKey, CollectionOrdering.Matching);
			await Assert.That(fromPublicKey.TryImportPublicKey(publicKey)).IsTrue();
			await Assert.That(fromPublicKey.HasPrivateKey).IsFalse();
			await Assert.That(fromPublicKey.HasPublicKey).IsTrue();
			await Assert.That(fromPublicKey.PublicPoint).IsEqualTo(key.PublicPoint);
			await Assert.That(fromPublicKey.ExportPublicKey()).IsEquivalentTo(publicKey, CollectionOrdering.Matching);
		}
	}

	[Test]
	public async Task ImportPublicKeyRejectsPointsOffTheCurve()
	{
		using (Assert.Multiple())
		{
			foreach ((string name, byte[] source) in InvalidPeerKeys())
			{
				KeyCase key = curve.NewKey();
				key.GenerateKey();
				await Assert.That(key.TryImportPublicKey(source)).IsFalse().Because(name);
				await AssertCleared(key, name);
			}
		}
	}

	[Test]
	public async Task MissingKeysThrow()
	{
		byte[] g = curve.EncodePoint(curve.Reference.Generator);
		KeyCase empty = curve.NewKey();
		KeyCase publicOnly = curve.NewKey();
		_ = publicOnly.TryImportPublicKey(g);

		using (Assert.Multiple())
		{
			await Assert.That(empty.ExportPublicKey).ThrowsExactly<InvalidOperationException>();
			await Assert.That(publicOnly.ExportPrivateKey).ThrowsExactly<InvalidOperationException>();
			await Assert.That(() => publicOnly.DeriveSharedSecret(g)).ThrowsExactly<InvalidOperationException>();
		}
	}

	[Test]
	public async Task DestinationsMayBeLonger()
	{
		KeyCase key = curve.NewKey();
		key.GenerateKey();
		byte[] peer = curve.EncodePoint(curve.Reference.Generator);
		byte[] privateKey = CreateGuardedBuffer(0, key.PrivateKeyLength, 1);
		byte[] publicKey = CreateGuardedBuffer(0, key.PublicKeyLength, 1);
		byte[] sharedSecret = CreateGuardedBuffer(0, key.SharedSecretLength, 1);

		using (Assert.Multiple())
		{
			await AssertOutput(privateKey, curve.EncodeScalar(key.PrivateScalar), key.ExportPrivateKey(privateKey));
			await AssertOutput(publicKey, curve.EncodePoint(key.PublicPoint), key.ExportPublicKey(publicKey));
			await Assert.That(key.TryDeriveSharedSecret(peer, sharedSecret)).IsTrue();
			await AssertOutput(sharedSecret, curve.EncodeCoordinate(key.PublicPoint.X));
			await Assert.That(() => key.ExportPrivateKey(new byte[key.PrivateKeyLength - 1])).ThrowsExactly<ArgumentOutOfRangeException>().WithParameterName("destination");
			await Assert.That(() => key.ExportPublicKey(new byte[key.PublicKeyLength - 1])).ThrowsExactly<ArgumentOutOfRangeException>().WithParameterName("destination");
			await Assert.That(() => key.TryDeriveSharedSecret(peer, new byte[key.SharedSecretLength - 1])).ThrowsExactly<ArgumentOutOfRangeException>().WithParameterName("sharedSecret");
		}
	}

	[Test]
	public async Task SharedSecretIsTheXOfTheProduct()
	{
		ECReference reference = curve.Reference;
		BigInteger n = curve.Order;
		Random random = new(2);
		List<(BigInteger, BigInteger)> pairs = [(1, 1), (1, n - 1), (n - 1, n - 1)];
		List<string> failures = [];

		for (int i = 0; i < Iterations; ++i)
		{
			pairs.Add((1 + ECReference.RandomBelow(random, n - 1), 1 + ECReference.RandomBelow(random, n - 1)));
		}

		foreach ((BigInteger a, BigInteger b) in pairs)
		{
			KeyCase left = curve.NewKey();
			KeyCase right = curve.NewKey();
			_ = left.TryImportPrivateKey(curve.EncodeScalar(a));
			_ = right.TryImportPrivateKey(curve.EncodeScalar(b));
			byte[] expected = curve.EncodeCoordinate(reference.PublicKey(a * b % n).X);

			if (left.DeriveSharedSecret(right.ExportPublicKey()) is not { } fromLeft || !fromLeft.AsSpan().SequenceEqual(expected)
				|| right.DeriveSharedSecret(left.ExportPublicKey()) is not { } fromRight || !fromRight.AsSpan().SequenceEqual(expected))
			{
				failures.Add($"{a:X} and {b:X}");
			}
		}

		await Assert.That(failures).IsEmpty();
	}

	[Test]
	public async Task SharedSecretRejectsPointsOffTheCurve()
	{
		KeyCase key = curve.NewKey();
		key.GenerateKey();
		byte[] destination = new byte[key.SharedSecretLength];

		using (Assert.Multiple())
		{
			foreach ((string name, byte[] peer) in InvalidPeerKeys())
			{
				PrepareDestination(destination);
				await Assert.That(key.TryDeriveSharedSecret(peer, destination)).IsFalse().Because(name);
				await Assert.That(destination).All(static value => value is DestinationSentinel).Because(name);
			}
		}
	}

	[Test]
	public async Task ClearErasesTheKey()
	{
		KeyCase key = curve.NewKey();
		key.GenerateKey();

		using (Assert.Multiple())
		{
			await Assert.That(key.Storage()).Any(static b => b is not 0);
			key.Clear();
			await AssertCleared(key, nameof(KeyCase.Clear));
		}
	}

	private static async Task AssertCleared(KeyCase key, string reason)
	{
		await Assert.That(key.HasPrivateKey).IsFalse().Because(reason);
		await Assert.That(key.HasPublicKey).IsFalse().Because(reason);
		await Assert.That(key.Storage()).All(static b => b is 0).Because(reason);
	}

	private IEnumerable<(string Name, byte[] Encoding)> InvalidPeerKeys()
	{
		CurvePoint g = curve.Reference.Generator;
		byte[] encoding = curve.EncodePoint(g);
		yield return ("empty", []);
		yield return ("the compressed form", [(byte)(g.Y.IsEven ? 0x02 : 0x03), .. curve.EncodeCoordinate(g.X)]);
		yield return ("prefix 0x06", [0x06, .. encoding.AsSpan(1)]);
		yield return ("(x, y + 1)", curve.EncodePoint(g with { Y = curve.Reference.Mod(g.Y + 1) }));
	}
}
