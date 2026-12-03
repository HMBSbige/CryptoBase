using CryptoBase.Abstractions.Signatures;
using CryptoBase.EllipticCurves;
using CryptoBase.Signatures.Ecdsa;
using CryptoBase.Tests.EllipticCurves;
using System.Formats.Asn1;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using static CryptoBase.Tests.Signatures.Ecdsa.EcdsaKnownAnswerTest;
using static CryptoBase.Tests.Signatures.Ecdsa.EcdsaTestUtils;
using static CryptoBase.Tests.Signatures.SignatureTestUtils;
using static CryptoBase.Tests.TestUtils;

namespace CryptoBase.Tests.Signatures.Ecdsa;

[GenerateGenericTest(typeof(EcdsaP256))]
[GenerateGenericTest(typeof(EcdsaP384))]
[GenerateGenericTest(typeof(EcdsaP521))]
internal sealed class EcdsaTest<T> where T : class, IEcdsa<T>
{
	[Test]
	public async Task LengthsFollowTheCurve()
	{
		CurveCase curve = CurveOf<T>();
		using T key = T.GenerateKey();
		int integerLength = 2 + curve.ScalarBitLength / 8 + 1;
		int maxDerLength = 2 * integerLength + (2 * integerLength < 0x80 ? 2 : 3);

		using (Assert.Multiple())
		{
			await Assert.That(T.PrivateKeyLength).IsEqualTo(curve.ScalarLength);
			await Assert.That(T.PublicKeyLength).IsEqualTo(curve.PublicKeyLength);

			foreach (SignatureAlgorithm algorithm in Algorithms)
			{
				await Assert.That(key.GetMaxSignatureLength(algorithm)).IsEqualTo(maxDerLength);
			}
		}
	}

	[Test]
	public async Task RawKeysRoundTrip()
	{
		using T generated = T.GenerateKey();
		byte[] privateKey = ExportPrivateKey(generated);
		byte[] publicKey = ExportPublicKey(generated);
		using T fromPrivateKey = T.ImportPrivateKey(privateKey);
		using T fromPublicKey = T.ImportPublicKey(publicKey);
		CurveCase curve = CurveOf<T>();
		BigInteger d = new(privateKey, isUnsigned: true, isBigEndian: true);
		byte[] message = CreateDeterministicSource(50);
		byte[] signature = Sign(fromPrivateKey, SignatureAlgorithm.EcdsaSha256, message);

		using (Assert.Multiple())
		{
			await Assert.That(ExportPrivateKey(fromPrivateKey)).IsEquivalentTo(privateKey, CollectionOrdering.Matching);
			await Assert.That(ExportPublicKey(fromPrivateKey)).IsEquivalentTo(publicKey, CollectionOrdering.Matching);
			await Assert.That(ExportPublicKey(fromPublicKey)).IsEquivalentTo(publicKey, CollectionOrdering.Matching);
			await Assert.That(publicKey).IsEquivalentTo(curve.EncodePoint(curve.Reference.PublicKey(d)), CollectionOrdering.Matching);
			await Assert.That(fromPublicKey.HasPrivateKey).IsFalse();
			await Assert.That(() => fromPublicKey.ExportPrivateKey(new byte[T.PrivateKeyLength])).ThrowsExactly<InvalidOperationException>();
			await Assert.That(fromPublicKey.Verify(SignatureAlgorithm.EcdsaSha256, message, signature)).IsTrue();
			await Assert.That(generated.Verify(SignatureAlgorithm.EcdsaSha256, message, signature)).IsTrue();
		}
	}

	[Test]
	public async Task PrivateKeysOutsideTheRangeThrow()
	{
		CurveCase curve = CurveOf<T>();
		BigInteger n = curve.Order;
		int length = T.PrivateKeyLength;
		byte[] valid = curve.EncodeScalar(n - 1);
		List<byte[]> invalid =
		[
			curve.EncodeScalar(0), curve.EncodeScalar(n), curve.EncodeScalar(n + 1), Enumerable.Repeat((byte)0xFF, length).ToArray(),
			valid.AsSpan(1).ToArray(), [0, .. valid], [], [0, .. curve.EncodeScalar(1)]
		];

		// The leading bytes above that of n, with 1 below them; there are none where n starts with 0xFF.
		for (int top = (int)(n >> 8 * (length - 1)) + 1; top <= 0xFF; ++top)
		{
			invalid.Add(curve.EncodeScalar(((BigInteger)top << 8 * (length - 1)) + 1));
		}

		using T one = T.ImportPrivateKey(curve.EncodeScalar(1));
		using T last = T.ImportPrivateKey(valid);

		using (Assert.Multiple())
		{
			await Assert.That(ExportPublicKey(one)).IsEquivalentTo(curve.EncodePoint(curve.Reference.Generator), CollectionOrdering.Matching);
			await Assert.That(ExportPublicKey(last)).IsEquivalentTo(curve.EncodePoint(curve.Reference.PublicKey(n - 1)), CollectionOrdering.Matching);

			foreach (byte[] encoding in invalid)
			{
				await Assert.That(() => T.ImportPrivateKey(encoding)).Throws<ArgumentException>().WithParameterName("source");
			}
		}
	}

	[Test]
	public async Task InvalidPublicKeysThrow()
	{
		CurveCase curve = CurveOf<T>();
		using T key = T.GenerateKey();
		byte[] publicKey = ExportPublicKey(key);
		int length = curve.FieldLength;
		byte[] x = publicKey.AsSpan(1, length).ToArray();
		byte[] y = publicKey.AsSpan(1 + length).ToArray();
		BigInteger p = curve.FieldModulus;
		BigInteger yValue = new(y, isUnsigned: true, isBigEndian: true);
		byte[][] invalid =
		[
			[(byte)(2 + (y[^1] & 1)), .. x], [0x06, .. x, .. y], [0x07, .. x, .. y], [0x05, .. x, .. y], [0x00], new byte[T.PublicKeyLength],
			[0x04, .. x, .. curve.EncodeCoordinate((yValue + 1) % p)], [0x04, .. curve.EncodeCoordinate(p), .. y], [0x04, .. x, .. curve.EncodeCoordinate(p)],
			publicKey.AsSpan(0, publicKey.Length - 1).ToArray(), [.. publicKey, 0], []
		];

		using (Assert.Multiple())
		{
			foreach (byte[] encoding in invalid)
			{
				await Assert.That(() => T.ImportPublicKey(encoding)).Throws<ArgumentException>().WithParameterName("source");
			}
		}
	}

	[Test]
	public async Task OnlyTheAdditionalDataVariesTheSignature()
	{
		using T key = T.GenerateKey();
		byte[] message = CreateDeterministicSource(30);
		byte[] additionalData = CreateDeterministicSource(32);

		using (Assert.Multiple())
		{
			foreach (SignatureAlgorithm algorithm in Algorithms)
			{
				byte[] deterministic = Sign(key, algorithm, message, []);
				byte[] hedged = Sign(key, algorithm, message, additionalData);
				byte[] randomized = Sign(key, algorithm, message);

				await Assert.That(Sign(key, algorithm, message, [])).IsEquivalentTo(deterministic, CollectionOrdering.Matching);
				await Assert.That(Sign(key, algorithm, message, additionalData)).IsEquivalentTo(hedged, CollectionOrdering.Matching);
				await Assert.That(hedged).IsNotEquivalentTo(deterministic);
				await Assert.That(Sign(key, algorithm, message, Flip(additionalData, 31))).IsNotEquivalentTo(hedged);
				await Assert.That(randomized).IsNotEquivalentTo(deterministic);
				await Assert.That(key.Verify(algorithm, message, deterministic)).IsTrue();
				await Assert.That(key.Verify(algorithm, message, hedged)).IsTrue();
				await Assert.That(key.Verify(algorithm, message, randomized)).IsTrue();
			}
		}
	}

	// The key and hashes are fixed so that they give INTEGERs both with a leading 0 and with a leading byte dropped.
	[Test]
	public async Task DerSignaturesAreShortest()
	{
		CurveCase curve = CurveOf<T>();
		using T key = T.ImportPrivateKey(curve.EncodeScalar(new BigInteger(CreateDeterministicSource(T.PrivateKeyLength), isUnsigned: true) % curve.Order));
		int length = T.PrivateKeyLength;
		int maxLength = key.GetMaxSignatureLength(SignatureAlgorithm.EcdsaSha256);
		int longest = 0;
		int shortestInteger = int.MaxValue;
		int mismatches = 0;

		for (int i = 0; i < 1024; ++i)
		{
			byte[] hash = CreateDeterministicSource(32 + i % 33);
			hash[0] ^= (byte)i;
			hash[1] ^= (byte)(i >> 8);
			byte[] der = SignHash(key, SignatureAlgorithm.EcdsaSha256, hash, []);
			AsnDecoder.ReadSequence(der, AsnEncodingRules.DER, out int offset, out int contentLength, out int consumed);
			ReadOnlySpan<byte> contents = der.AsSpan(offset, contentLength);
			ReadOnlySpan<byte> r = AsnDecoder.ReadIntegerBytes(contents, AsnEncodingRules.DER, out int rLength);
			ReadOnlySpan<byte> s = AsnDecoder.ReadIntegerBytes(contents.Slice(rLength), AsnEncodingRules.DER, out int sLength);
			longest = Math.Max(longest, der.Length);
			shortestInteger = Math.Min(shortestInteger, Math.Min(r.Length, s.Length));

			if (consumed != der.Length || rLength + sLength != contents.Length || !key.VerifyHash(hash, der))
			{
				++mismatches;
			}
		}

		using (Assert.Multiple())
		{
			await Assert.That(mismatches).IsZero();
			await Assert.That(longest).IsEqualTo(maxLength);
			await Assert.That(shortestInteger).IsLessThan(length);
		}
	}

	// The message gives an r and s that need no leading 0, so that adding one is the only fault.
	[Test]
	public async Task OnlyStrictDerVerifies()
	{
		BigInteger n = CurveOf<T>().Order;
		using T key = T.GenerateKey();
		byte[] message;
		BigInteger r;
		BigInteger s;
		int attempt = 0;

		do
		{
			message = CreateDeterministicSource(20 + attempt++);
			(r, s) = ReadDerSignature(Sign(key, SignatureAlgorithm.EcdsaSha256, message, []));
		}
		while (Integer(r)[2] is 0 || Integer(s)[2] is 0);

		byte[] rInteger = Integer(r);
		byte[] sInteger = Integer(s);
		byte[] signature = Element(0x30, [.. rInteger, .. sInteger]);
		byte[][] invalid =
		[
			Element(0x30, [.. Element(0x02, [0, .. rInteger.AsSpan(2)]), .. sInteger]), Element(0x30, [.. rInteger, .. Element(0x02, [0, .. sInteger.AsSpan(2)])]),
			LongForm(0x30, [.. rInteger, .. sInteger]), [0x30, 0x80, .. rInteger, .. sInteger, 0, 0], [0x30, 0x82, 0, (byte)(rInteger.Length + sInteger.Length), .. rInteger, .. sInteger],
			Element(0x30, [.. LongForm(0x02, rInteger.AsSpan(2).ToArray()), .. sInteger]), Element(0x30, [.. Element(0x02, [0, 0, .. rInteger.AsSpan(2)]), .. sInteger]),
			Element(0x30, [.. rInteger, .. Element(0x02, [0, 0, .. sInteger.AsSpan(2)])]), Element(0x30, [.. Integer(r + n), .. sInteger]),
			Element(0x30, [.. rInteger, .. Integer(s + n)]), Element(0x30, [.. Integer(r - n), .. sInteger]), Element(0x30, [.. rInteger, .. Integer(n - s - n)]),
			Element(0x30, [.. Integer(0), .. sInteger]), Element(0x30, [.. rInteger, .. Integer(0)]), Element(0x30, [.. Integer(n), .. sInteger]),
			Element(0x30, [.. rInteger, .. Integer(n)]), Element(0x30, [.. rInteger]), Element(0x30, [.. rInteger, .. sInteger, .. Integer(1)]),
			Element(0x30, [.. rInteger, .. sInteger, 0x05, 0x00]), Element(0x30, [.. rInteger, .. Element(0x02, [])]), [.. signature, 0],
			Element(0x31, [.. rInteger, .. sInteger]), Element(0x30, [0x03, .. rInteger.AsSpan(1), .. sInteger]), Element(0x30, [0x02, 0x81, .. rInteger.AsSpan(1), .. sInteger]),
			[0x30, 0x84, 0xFF, 0xFF, 0xFF, 0xFF, .. rInteger, .. sInteger], [0x30, 0xFF, .. rInteger, .. sInteger], signature.AsSpan(0, signature.Length - 1).ToArray(),
			[0x30], [.. Header(0x30, rInteger.Length + sInteger.Length + 1), .. rInteger, .. sInteger], [], [0x30, 0x00]
		];

		using (Assert.Multiple())
		{
			await Assert.That(key.Verify(SignatureAlgorithm.EcdsaSha256, message, signature)).IsTrue();
			await Assert.That(key.Verify(SignatureAlgorithm.EcdsaSha256, message, Element(0x30, [.. rInteger, .. Integer(n - s)]))).IsTrue();

			for (int i = 0; i < invalid.Length; ++i)
			{
				await Assert.That(key.Verify(SignatureAlgorithm.EcdsaSha256, message, invalid[i])).IsFalse().Because($"DER case {i}");
			}
		}
	}

	// Hashes from empty to longer than n, truncated to its bit length, and hashes with e ≡ 0, which make u1·G the point at infinity.
	[Test]
	public async Task HashesOfAnyLengthAreTruncated()
	{
		CurveCase curve = CurveOf<T>();
		using T key = T.GenerateKey();
		int length = T.PrivateKeyLength;
		int shift = 8 * length - curve.ScalarBitLength;
		byte[] publicKey = ExportPublicKey(key);
		List<byte[]> hashes = [];

		foreach (int hashLength in (int[])[0, 1, 20, length - 1, length, length + 1, 48, 64, 100])
		{
			hashes.Add(CreateDeterministicSource(hashLength));
		}

		// Each of these has e = 0.
		hashes.Add(new byte[length]);
		hashes.Add(CurveCase.EncodeInteger(curve.Order << shift, length));
		hashes.Add([.. CurveCase.EncodeInteger(curve.Order << shift, length), .. CreateDeterministicSource(7)]);
		List<(BigInteger E, byte[] Signature)> cases = [];

		foreach (byte[] hash in hashes)
		{
			BigInteger e = new(TruncatedHash(hash, curve), isUnsigned: true, isBigEndian: true);

			foreach (SignatureAlgorithm algorithm in Algorithms)
			{
				cases.Add((e, SignHash(key, algorithm, hash, CreateDeterministicSource(3))));
			}
		}

		bool[] expected = ReferenceVerifies(curve, publicKey, cases);
		List<int> failed = [];

		for (int j = 0; j < cases.Count; ++j)
		{
			int i = j / Algorithms.Length;

			if (!expected[j] || !key.VerifyHash(hashes[i], cases[j].Signature))
			{
				failed.Add(i);
			}
		}

		byte[] zeroSignature = SignHash(key, SignatureAlgorithm.EcdsaSha256, new byte[length], []);

		using (Assert.Multiple())
		{
			await Assert.That(failed).IsEmpty();

			foreach (byte[] hash in hashes.Slice(hashes.Count - 3, 3))
			{
				await Assert.That(key.VerifyHash(hash, zeroSignature)).IsTrue();
			}

			await Assert.That(key.VerifyHash([1], zeroSignature)).IsFalse();
		}
	}

	// e ≡ −r·d makes R the point at infinity, which verification must reject before it compares x(R) with r.
	[Test]
	public async Task PointAtInfinityDoesNotVerify()
	{
		CurveCase curve = CurveOf<T>();
		ECReference reference = curve.Reference;
		BigInteger n = curve.Order;
		using T key = T.GenerateKey();
		int length = T.PrivateKeyLength;
		int shift = 8 * length - curve.ScalarBitLength;
		BigInteger d = new(ExportPrivateKey(key), isUnsigned: true, isBigEndian: true);
		CurvePoint q = reference.PublicKey(d);

		using (Assert.Multiple())
		{
			foreach ((BigInteger r, BigInteger s) in ((BigInteger, BigInteger)[])[(1, 1), (n - 1, n - 1), (d, n / 3)])
			{
				BigInteger e = (n - r * d % n) % n;
				BigInteger w = BigInteger.ModPow(s, n - 2, n);
				byte[] hash = CurveCase.EncodeInteger(e << shift, length);
				byte[] signature = DerSignature(r, s);

				await Assert.That(reference.Add(reference.Multiply(reference.Generator, e * w % n), reference.Multiply(q, r * w % n))).IsNull();
				await Assert.That(key.VerifyHash(hash, signature)).IsFalse().Because($"r = {r}, s = {s}");
			}
		}
	}

	// The first verification with an instance goes without the table of its public key, and the later ones use it, so both must decide alike: here valid signatures, the same signatures over other hashes, r and s at the ends of [1, n − 1], and R = O.
	[Test]
	public async Task FirstAndLaterVerificationsAgree()
	{
		CurveCase curve = CurveOf<T>();
		BigInteger n = curve.Order;
		using T signer = T.GenerateKey();
		byte[] publicKey = ExportPublicKey(signer);
		BigInteger d = new(ExportPrivateKey(signer), isUnsigned: true, isBigEndian: true);
		Random random = new(7);
		List<(BigInteger E, byte[] Signature)> cases = [];

		for (int i = 0; i < 4; ++i)
		{
			BigInteger e = ECReference.RandomBelow(random, n);
			byte[] signature = SignHash(signer, SignatureAlgorithm.EcdsaSha256, HashOf(curve, e), []);
			cases.Add((e, signature));
			cases.Add(((e + 1) % n, signature));
		}

		foreach (BigInteger r in (BigInteger[])[1, n - 1])
		{
			foreach (BigInteger s in (BigInteger[])[1, n - 1])
			{
				byte[] signature = DerSignature(r, s);
				cases.Add((0, signature));
				cases.Add((ECReference.RandomBelow(random, n), signature));
				cases.Add(((n - r * d % n) % n, signature));
			}
		}

		using T later = T.ImportPublicKey(publicKey);
		bool[] expected = ReferenceVerifies(curve, publicKey, cases);
		List<string> failures = [];

		for (int i = 0; i < 2; ++i)
		{
			_ = later.VerifyHash(HashOf(curve, cases[0].E), cases[0].Signature);
		}

		for (int i = 0; i < cases.Count; ++i)
		{
			(BigInteger e, byte[] signature) = cases[i];
			using T first = T.ImportPublicKey(publicKey);
			byte[] hash = HashOf(curve, e);

			if (first.VerifyHash(hash, signature) != expected[i] || later.VerifyHash(hash, signature) != expected[i])
			{
				failures.Add($"e = {e:X}, signature = {Convert.ToHexString(signature)}, expected {expected[i]}");
			}
		}

		using (Assert.Multiple())
		{
			await Assert.That(expected).Contains(true).And.Contains(false);
			await Assert.That(failures).IsEmpty();
		}
	}

	// Threads that verify with a new instance at once may each build the table of its public key.
	[Test]
	public async Task ConcurrentVerificationsWithANewInstanceAgree()
	{
		const int threadCount = 8;
		using T signer = T.GenerateKey();
		byte[] publicKey = ExportPublicKey(signer);
		byte[] message = CreateDeterministicSource(30);
		byte[] other = CreateDeterministicSource(31);
		byte[] signature = Sign(signer, SignatureAlgorithm.EcdsaSha256, message, []);
		int failures = 0;

		for (int round = 0; round < 4; ++round)
		{
			using T key = T.ImportPublicKey(publicKey);
			using Barrier barrier = new(threadCount);
			Task[] tasks = new Task[threadCount];

			for (int i = 0; i < tasks.Length; ++i)
			{
				tasks[i] = Task.Factory.StartNew(() =>
				{
					barrier.SignalAndWait();

					for (int k = 0; k < 4; ++k)
					{
						if (!key.Verify(SignatureAlgorithm.EcdsaSha256, message, signature) || key.Verify(SignatureAlgorithm.EcdsaSha256, other, signature))
						{
							Interlocked.Increment(ref failures);
						}
					}
				}, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
			}

			await Task.WhenAll(tasks);
		}

		await Assert.That(failures).IsZero();
	}

	[Test]
	public async Task Pkcs8ImportAcceptsOptionalPartsThatMatch()
	{
		string curveOid = CurveOf<T>().Parameters.Oid;
		using T key = T.GenerateKey();
		byte[] d = ExportPrivateKey(key);
		byte[] q = ExportPublicKey(key);
		byte[] expected = ExportPkcs8PrivateKey(key);
		byte[][] encodings =
		[
			Pkcs8(curveOid, ECPrivateKey(1, d, null, null)), Pkcs8(curveOid, ECPrivateKey(1, d, curveOid, null)), Pkcs8(curveOid, ECPrivateKey(1, d, null, q)),
			Pkcs8(curveOid, ECPrivateKey(1, d, curveOid, q)), Pkcs8(curveOid, ECPrivateKey(1, d, null, null), q), Pkcs8(curveOid, ECPrivateKey(1, d, curveOid, q), q)
		];

		using (Assert.Multiple())
		{
			await Assert.That(encodings[3]).IsEquivalentTo(expected, CollectionOrdering.Matching);

			foreach (byte[] encoding in encodings)
			{
				using T imported = T.ImportPkcs8PrivateKey(encoding);
				await Assert.That(ExportPkcs8PrivateKey(imported)).IsEquivalentTo(expected, CollectionOrdering.Matching);
			}
		}
	}

	[Test]
	public async Task Pkcs8ImportRejectsInconsistentKeys()
	{
		CurveCase curve = CurveOf<T>();
		string curveOid = curve.Parameters.Oid;
		string otherCurveOid = CurveCase.All().First(candidate => candidate.Name != curve.Name).Parameters.Oid;
		using T key = T.GenerateKey();
		using T other = T.GenerateKey();
		byte[] d = ExportPrivateKey(key);
		byte[] q = ExportPublicKey(key);
		byte[] otherQ = ExportPublicKey(other);
		byte[] compressedQ = [(byte)(2 + (q[^1] & 1)), .. q.AsSpan(1, curve.FieldLength)];
		byte[] valid = ECPrivateKey(1, d, curveOid, q);
		AsnWriter nullParameters = new(AsnEncodingRules.DER);

		using (nullParameters.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
		{
			nullParameters.WriteNull();
		}

		byte[][] invalid =
		[
			Pkcs8(curveOid, ECPrivateKey(1, d, otherCurveOid, q)), Pkcs8(curveOid, ECPrivateKey(1, d, curveOid, otherQ)), Pkcs8(curveOid, ECPrivateKey(1, d, curveOid, compressedQ)),
			Pkcs8(curveOid, ECPrivateKey(1, d, null, otherQ)), Pkcs8(curveOid, ECPrivateKey(1, d, curveOid, q), otherQ), Pkcs8(curveOid, ECPrivateKey(1, d, null, null), compressedQ),
			Pkcs8(curveOid, ECPrivateKey(0, d, curveOid, q)), Pkcs8(curveOid, ECPrivateKey(2, d, curveOid, q)),
			Pkcs8(curveOid, ECPrivateKey(1, d.AsSpan(1).ToArray(), curveOid, null)), Pkcs8(curveOid, ECPrivateKey(1, [0, .. d], curveOid, null)),
			Pkcs8(curveOid, ECPrivateKey(1, curve.EncodeScalar(0), null, null)), Pkcs8(curveOid, ECPrivateKey(1, curve.EncodeScalar(curve.Order), null, null)),
			Pkcs8(curveOid, ECPrivateKey(1, Enumerable.Repeat((byte)0xFF, d.Length).ToArray(), null, null)),
			Pkcs8(curveOid, ECPrivateKey(1, d, curveOid, q, [0x05, 0x00])), Pkcs8(curveOid, [.. valid, 0x05, 0x00]), Pkcs8(curveOid, [.. valid, 0]),
			Pkcs8(curveOid, ECPrivateKey(1, d, null, null, [.. Element(0xA1, Element(0x03, [0, .. q])), .. Element(0xA0, Oid(curveOid))])),
			Pkcs8(curveOid, ECPrivateKey(1, d, null, null, nullParameters.Encode())), Pkcs8(curveOid, ECPrivateKey(1, d, null, null, Element(0xA2, [0x05, 0x00]))),
			Pkcs8(curveOid, ECPrivateKey(1, d, null, null, Element(0xA1, Element(0x03, [1, .. q])))), Pkcs8(curveOid, ECPrivateKey(1, d, null, null, Element(0xA1, Element(0x04, q)))),
			Pkcs8(curveOid, ECPrivateKey(1, d, null, null, Element(0xA1, [.. Element(0x03, [0, .. q]), 0x05, 0x00]))), Pkcs8(curveOid, ECPrivateKey(1, d, null, null, Element(0xA0, [.. Oid(curveOid), 0x05, 0x00]))),
			Pkcs8(curveOid, ECPrivateKey(1, d, curveOid, q, Element(0xA1, Element(0x03, [0, .. q])))), Pkcs8(curveOid, [0x04, (byte)d.Length, .. d]),
			Pkcs8(curveOid, ECPrivateKey(1, d, curveOid, [])), Pkcs8(curveOid, valid, []), Pkcs8(otherCurveOid, valid)
		];

		using T imported = T.ImportPkcs8PrivateKey(Pkcs8(curveOid, valid));

		using (Assert.Multiple())
		{
			await Assert.That(ExportPrivateKey(imported)).IsEquivalentTo(d, CollectionOrdering.Matching);

			for (int i = 0; i < invalid.Length; ++i)
			{
				byte[] encoding = invalid[i];
				await Assert.That(() => T.ImportPkcs8PrivateKey(encoding)).Throws<ArgumentException>().WithParameterName("source").Because($"case {i}");
			}
		}
	}

	[Test]
	public async Task DisposedInstancesThrow()
	{
		T key = T.GenerateKey();
		byte[] message = CreateDeterministicSource(10);
		byte[] signature = Sign(key, SignatureAlgorithm.EcdsaSha256, message, []);
		key.Dispose();

		using (Assert.Multiple())
		{
			await Assert.That(() => key.ExportPrivateKey(new byte[T.PrivateKeyLength])).ThrowsExactly<ObjectDisposedException>();
			await Assert.That(() => key.ExportPublicKey(new byte[T.PublicKeyLength])).ThrowsExactly<ObjectDisposedException>();
			await Assert.That(() => key.Sign(SignatureAlgorithm.EcdsaSha256, message, [], new byte[100])).ThrowsExactly<ObjectDisposedException>();
			await Assert.That(() => key.SignHash(SignatureAlgorithm.EcdsaSha256, message, [], new byte[100])).ThrowsExactly<ObjectDisposedException>();
			await Assert.That(() => key.Verify(SignatureAlgorithm.EcdsaSha256, message, signature)).ThrowsExactly<ObjectDisposedException>();
			await Assert.That(() => key.VerifyHash(message, signature)).ThrowsExactly<ObjectDisposedException>();
		}
	}

	[Test]
	public async Task SigningAndVerificationDoNotAllocate()
	{
		// Without optimization, every read of a constant ReadOnlySpan<ulong>, such as the curve constants, allocates a field handle.
		SkipUnlessOptimized<T>();

		using T key = T.GenerateKey();
		using T verifier = T.ImportPublicKey(ExportPublicKey(key));
		using T otherVerifier = T.ImportPublicKey(ExportPublicKey(key));
		byte[] message = CreateDeterministicSource(100);
		byte[] signature = new byte[key.GetMaxSignatureLength(SignatureAlgorithm.EcdsaSha512)];

		// Before the measurement, the second verification with key allocates the table of its public key; within it, key verifies with that table and verifier for the first time, without one.
		// Native AOT allocates the first time a path runs from a call site, so verifier verifies through Verify, which otherVerifier takes first, also without a table.
		bool valid = Exercise(key, message, signature);
		int written = key.Sign(SignatureAlgorithm.EcdsaSha256, message, signature);
		valid &= Verify(otherVerifier, SignatureAlgorithm.EcdsaSha256, message, signature.AsSpan(0, written));
		long before = GC.GetAllocatedBytesForCurrentThread();
		valid &= Verify(verifier, SignatureAlgorithm.EcdsaSha256, message, signature.AsSpan(0, written));
		valid &= Exercise(key, message, signature);
		long allocated = GC.GetAllocatedBytesForCurrentThread() - before;

		using (Assert.Multiple())
		{
			await Assert.That(allocated).IsZero();
			await Assert.That(valid).IsTrue();
		}

		static bool Exercise(T key, byte[] message, byte[] signature)
		{
			bool valid = true;

			foreach (SignatureAlgorithm algorithm in Algorithms)
			{
				int written = key.Sign(algorithm, message, signature);
				valid &= key.Verify(algorithm, message, signature.AsSpan(0, written));
				written = key.Sign(algorithm, message, [], signature);
				valid &= key.Verify(algorithm, message, signature.AsSpan(0, written));
			}

			return valid;
		}

		static bool Verify(T key, SignatureAlgorithm algorithm, byte[] message, ReadOnlySpan<byte> signature)
		{
			return key.Verify(algorithm, message, signature);
		}
	}

	// A hash of the length of n that truncates to e.
	private static byte[] HashOf(CurveCase curve, BigInteger e)
	{
		return CurveCase.EncodeInteger(e << 8 * curve.ScalarLength - curve.ScalarBitLength, curve.ScalarLength);
	}

	// Whether each signature verifies over its e, with the multiplications of all of them at once.
	private static bool[] ReferenceVerifies(CurveCase curve, byte[] publicKey, IReadOnlyList<(BigInteger E, byte[] Signature)> cases)
	{
		ECReference reference = curve.Reference;
		BigInteger n = reference.N;
		(BigInteger R, BigInteger S)[] values = [.. cases.Select(c => ReadDerSignature(c.Signature))];
		BigInteger[] r = [.. values.Select(value => value.R)];
		BigInteger[] s = [.. values.Select(value => value.S)];
		BigInteger[] w = [.. s.Select(value => BigInteger.ModPow(value, n - 2, n))];
		CurvePoint q = curve.DecodePoint(publicKey);
		CurvePoint?[] points = reference.Add(reference.Multiply(reference.Generator, [.. cases.Select((c, i) => c.E * w[i] % n)]), reference.Multiply(q, [.. r.Select((value, i) => value * w[i] % n)]));
		return [.. points.Select((point, i) => r[i] > 0 && r[i] < n && s[i] > 0 && s[i] < n && point is not null && point.X % n == r[i])];
	}
}

internal sealed class EcdsaTest
{
	[Test]
	public async Task LengthsAreFixed()
	{
		using EcdsaP256 p256 = EcdsaP256.GenerateKey();
		using EcdsaP384 p384 = EcdsaP384.GenerateKey();
		using EcdsaP521 p521 = EcdsaP521.GenerateKey();

		using (Assert.Multiple())
		{
			await Assert.That(Lengths(p256)).IsEqualTo((32, 65, 91, 150, 72));
			await Assert.That(Lengths(p384)).IsEqualTo((48, 97, 120, 194, 104));
			await Assert.That(Lengths(p521)).IsEqualTo((66, 133, 158, 250, 139));
		}

		static (int, int, int, int, int) Lengths<T>(T key) where T : class, IEcdsa<T>
		{
			return (T.PrivateKeyLength, T.PublicKeyLength, key.SubjectPublicKeyInfoLength, key.Pkcs8PrivateKeyLength, key.GetMaxSignatureLength(SignatureAlgorithm.EcdsaSha512));
		}
	}

	[Test]
	public async Task P521SignaturesTakeTheLongLengthForm()
	{
		CurveCase curve = CurveOf<EcdsaP521>();
		using EcdsaP521 key = EcdsaP521.ImportPrivateKey(curve.EncodeScalar(curve.Order / 3));
		byte[] message = CreateDeterministicSource(10);
		byte[] signature = Sign(key, SignatureAlgorithm.EcdsaSha512, message, []);
		byte[] contents = signature.AsSpan(3).ToArray();

		using (Assert.Multiple())
		{
			await Assert.That(contents.Length).IsBetween(0x80, 0xFF);
			await Assert.That(signature.AsSpan(0, 3).ToArray()).IsEquivalentTo((byte[])[0x30, 0x81, (byte)contents.Length], CollectionOrdering.Matching);
			await Assert.That(key.Verify(SignatureAlgorithm.EcdsaSha512, message, signature)).IsTrue();
			await Assert.That(key.Verify(SignatureAlgorithm.EcdsaSha512, message, [0x30, 0x82, 0, (byte)contents.Length, .. contents])).IsFalse();
			await Assert.That(key.Verify(SignatureAlgorithm.EcdsaSha512, message, [0x30, 0x83, 0, 0, (byte)contents.Length, .. contents])).IsFalse();
			await Assert.That(key.Verify(SignatureAlgorithm.EcdsaSha512, message, [0x30, (byte)contents.Length, .. contents])).IsFalse();
			await Assert.That(key.Verify(SignatureAlgorithm.EcdsaSha512, message, [0x30, 0x80, .. contents, 0, 0])).IsFalse();
		}
	}

	// The table belongs to the public key, so whatever replaces the key must drop it: otherwise the new key would verify as the old one.
	[Test]
	public async Task ReplacingTheKeyDropsTheTable()
	{
		using EcdsaP256 first = EcdsaP256.GenerateKey();
		using EcdsaP256 second = EcdsaP256.GenerateKey();
		byte[] message = CreateDeterministicSource(20);
		byte[] firstPublicKey = ExportPublicKey(first);
		byte[] firstSignature = Sign(first, SignatureAlgorithm.EcdsaSha256, message, []);
		byte[] secondSignature = Sign(second, SignatureAlgorithm.EcdsaSha256, message, []);
		byte[] secondPublicKey = ExportPublicKey(second);
		byte[] secondPrivateKey = ExportPrivateKey(second);
		byte[] subjectPublicKeyInfo = ExportSubjectPublicKeyInfo(second);
		byte[] pkcs8 = ExportPkcs8PrivateKey(second);
		List<string> failures = [];

		for (int i = 0; i < 5; ++i)
		{
			EcdsaKey<P256Curve, P256Field52, P256Order> core = default;
			core.ImportPublicKey(firstPublicKey);
			bool verified = core.Verify(SignatureAlgorithm.EcdsaSha256, message, firstSignature) & core.Verify(SignatureAlgorithm.EcdsaSha256, message, firstSignature);

			switch (i)
			{
				case 0:
					core.ImportPublicKey(secondPublicKey);
					break;
				case 1:
					core.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo);
					break;
				case 2:
					core.ImportPrivateKey(secondPrivateKey);
					break;
				case 3:
					core.ImportPkcs8PrivateKey(pkcs8);
					break;
				default:
					core.GenerateKey();
					break;
			}

			for (int k = 0; k < 3; ++k)
			{
				verified &= !core.Verify(SignatureAlgorithm.EcdsaSha256, message, firstSignature) && (i is 4 || core.Verify(SignatureAlgorithm.EcdsaSha256, message, secondSignature));
			}

			if (!verified)
			{
				failures.Add($"replacement {i}");
			}

			core.Clear();
		}

		await Assert.That(failures).IsEmpty();
	}

	// The import sets the key before it compares the public key, so it must erase the key when they differ, together with the table of the key it replaces.
	[Test]
	public async Task FailedPkcs8ImportErasesTheKey()
	{
		string curveOid = CurveOf<EcdsaP256>().Parameters.Oid;
		using EcdsaP256 key = EcdsaP256.GenerateKey();
		using EcdsaP256 other = EcdsaP256.GenerateKey();
		byte[] d = ExportPrivateKey(key);
		byte[] otherQ = ExportPublicKey(other);
		byte[] message = CreateDeterministicSource(20);
		byte[] signature = Sign(other, SignatureAlgorithm.EcdsaSha256, message, []);
		List<bool> erased = [];

		foreach (byte[] encoding in (byte[][])[Pkcs8(curveOid, ECPrivateKey(1, d, curveOid, otherQ)), Pkcs8(curveOid, ECPrivateKey(1, d, curveOid, null), otherQ)])
		{
			EcdsaKey<P256Curve, P256Field52, P256Order> core = default;
			core.ImportPublicKey(otherQ);
			// The second verification builds the table.
			bool verified = core.Verify(SignatureAlgorithm.EcdsaSha256, message, signature) & core.Verify(SignatureAlgorithm.EcdsaSha256, message, signature);

			try
			{
				core.ImportPkcs8PrivateKey(encoding);
			}
			catch (ArgumentException)
			{
				erased.Add(verified && MemoryMarshal.CreateReadOnlySpan(ref Unsafe.As<EcdsaKey<P256Curve, P256Field52, P256Order>, byte>(ref core), Unsafe.SizeOf<EcdsaKey<P256Curve, P256Field52, P256Order>>()).IndexOfAnyExcept((byte)0) < 0);
			}
		}

		await Assert.That(erased).IsEquivalentTo([true, true], CollectionOrdering.Matching);
	}
}
