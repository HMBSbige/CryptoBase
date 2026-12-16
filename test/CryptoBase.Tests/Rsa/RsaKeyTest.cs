using CryptoBase.Abstractions.Signatures;
using CryptoBase.Rsa;
using System.Formats.Asn1;
using System.Numerics;
using System.Security.Cryptography;
using static CryptoBase.Tests.Rsa.RsaTestUtils;
using static CryptoBase.Tests.Signatures.SignatureTestUtils;
using static CryptoBase.Tests.TestUtils;

namespace CryptoBase.Tests.Rsa;

internal sealed class RsaKeyTest
{
	// FIPS 186-5: p and q of nlen/2 bits, each at least √2·2^(nlen/2 − 1), more than 2^(nlen/2 − 100) apart, and probably prime, with gcd(p − 1, e) = gcd(q − 1, e) = 1 (Appendix A.1.3);
	// and 2^(nlen/2) < d < LCM(p − 1, q − 1) with e·d ≡ 1 modulo the LCM (Appendix A.1.1, criterion 3).
	// The values of the Chinese remainder theorem follow from them (RFC 8017, Sec. 3.2).
	[Test]
	public async Task GeneratedKeysMeetFips186()
	{
		const ulong publicExponent = 8589934591;
		using RsaKey key = RsaKey.GenerateKey(2048, publicExponent);
		AsnReader reader = new AsnReader(ExportRsaPrivateKey(key), AsnEncodingRules.DER).ReadSequence();
		BigInteger version = reader.ReadInteger();
		(BigInteger n, BigInteger e, BigInteger d) = (reader.ReadInteger(), reader.ReadInteger(), reader.ReadInteger());
		(BigInteger p, BigInteger q) = (reader.ReadInteger(), reader.ReadInteger());
		(BigInteger dP, BigInteger dQ, BigInteger qInv) = (reader.ReadInteger(), reader.ReadInteger(), reader.ReadInteger());
		BigInteger lcm = (p - 1) * (q - 1) / BigInteger.GreatestCommonDivisor(p - 1, q - 1);
		BigInteger lowerBound = BigInteger.One << 2047;
		byte[] message = CreateDeterministicSource(50);
		using RSA bcl = RSA.Create();
		bcl.ImportRSAPublicKey(ExportRsaPublicKey(key), out _);

		using (Assert.Multiple())
		{
			await Assert.That(reader.HasData).IsFalse();
			await Assert.That(version).IsEqualTo(BigInteger.Zero);
			await Assert.That(key.ModulusBits).IsEqualTo(2048);
			await Assert.That(e).IsEqualTo(new BigInteger(publicExponent));
			await Assert.That(n).IsEqualTo(p * q);
			await Assert.That(n.GetBitLength()).IsEqualTo(2048);
			await Assert.That((p.GetBitLength(), q.GetBitLength())).IsEqualTo((1024L, 1024L));
			await Assert.That(p * p > lowerBound && q * q > lowerBound).IsTrue();
			await Assert.That(BigInteger.Abs(p - q)).IsGreaterThan(BigInteger.One << 924);
			await Assert.That(BigInteger.GreatestCommonDivisor(p - 1, e).IsOne && BigInteger.GreatestCommonDivisor(q - 1, e).IsOne).IsTrue();
			await Assert.That(IsProbablePrime(p) && IsProbablePrime(q)).IsTrue();
			await Assert.That(d).IsGreaterThan(BigInteger.One << 1024).And.IsLessThan(lcm);
			await Assert.That(e * d % lcm).IsEqualTo(BigInteger.One);
			await Assert.That((dP, dQ, qInv * q % p)).IsEqualTo((d % (p - 1), d % (q - 1), BigInteger.One));
			await Assert.That(Algorithms).All(key.Supports);

			foreach (SignatureAlgorithm algorithm in Algorithms)
			{
				(HashAlgorithmName hash, RSASignaturePadding padding, _) = ParametersOf(algorithm);
				await Assert.That(bcl.VerifyData(message, Sign(key, algorithm, message), hash, padding)).IsTrue().Because(algorithm.ToString());
			}
		}
	}

	[Test]
	[MatrixDataSource]
	public async Task GenerateKeyRejectsOtherModulusSizes([Matrix(0, -2048, 1024, 2040, 2047, 2049, 2052, 16392, int.MaxValue, int.MinValue)] int modulusBits)
	{
		await Assert.That(() => RsaKey.GenerateKey(modulusBits)).ThrowsExactly<ArgumentOutOfRangeException>().WithParameterName("modulusBits");
	}

	[Test]
	[MatrixDataSource]
	public async Task GenerateKeyRejectsOtherPublicExponents([Matrix<ulong>(0, 1, 3, 65535, 65536, 65538, 8589934592, 8589934593, ulong.MaxValue)] ulong publicExponent)
	{
		await Assert.That(() => RsaKey.GenerateKey(2048, publicExponent)).ThrowsExactly<ArgumentException>().WithParameterName("publicExponent");
	}

	[Test]
	[MatrixDataSource]
	public async Task SupportsTheAlgorithmsThatFitTheModulus([Matrix(512, 521, 522, 616, 617, 744, 745, 777, 778, 1033, 1034, 2048, 16384)] int bits)
	{
		using RsaKey key = RsaKey.ImportRsaPublicKey(RsaPublicKey(Modulus(bits), 65537));
		byte[] message = CreateDeterministicSource(10);
		byte[] signature = new byte[(bits + 7) / 8];

		using (Assert.Multiple())
		{
			await Assert.That(key.ModulusBits).IsEqualTo(bits);

			foreach (SignatureAlgorithm algorithm in Algorithms)
			{
				if (bits >= MinModulusBits[algorithm])
				{
					await Assert.That(key.Supports(algorithm)).IsTrue().Because(algorithm.ToString());
					await Assert.That(key.GetMaxSignatureLength(algorithm)).IsEqualTo(signature.Length).Because(algorithm.ToString());
					await Assert.That(key.Verify(algorithm, message, signature)).IsFalse().Because(algorithm.ToString());
					continue;
				}

				await Assert.That(key.Supports(algorithm)).IsFalse().Because(algorithm.ToString());
				await Assert.That(() => key.GetMaxSignatureLength(algorithm)).Throws<ArgumentException>().WithParameterName("algorithm");
				await Assert.That(() => key.Verify(algorithm, message, signature)).Throws<ArgumentException>().WithParameterName("algorithm");
			}
		}
	}

	public static IEnumerable<Func<(string Case, RSAParameters Key)>> SigningKeys()
	{
		yield return static () => ("512 bits", PrivateParameters(512));
		yield return static () => ("1025 bits, emLen = k − 1", PssExamples[1].Key);
		yield return static () => ("1026 bits, 7 unused bits in EM", PssExamples[2].Key);
		yield return static () => ("1031 bits, 2 unused bits in EM", PssExamples[7].Key);
		yield return static () => ("2048 bits", PrivateParameters());
	}

	// Each signature equals RSASP1 without the Chinese remainder theorem of the reference encoding: for RSASSA-PKCS1-v1_5 with the NULL parameters, and for RSASSA-PSS with the salt given.
	[Test]
	[MethodDataSource(nameof(SigningKeys))]
	public async Task SignaturesMatchTheReferenceEncodings(string @case, RSAParameters parameters)
	{
		using RsaKey key = RsaKey.ImportRsaPrivateKey(RsaPrivateKey(parameters));
		int bits = ModulusBits(parameters);
		int length = (bits + 7) / 8;
		byte[] message = CreateDeterministicSource(77);

		using (Assert.Multiple())
		{
			await Assert.That(Algorithms.Where(key.Supports)).IsEquivalentTo(Algorithms.Where(algorithm => bits >= MinModulusBits[algorithm]), CollectionOrdering.Matching).Because(@case);

			foreach (SignatureAlgorithm algorithm in Algorithms.Where(key.Supports))
			{
				(HashAlgorithmName hash, RSASignaturePadding padding, int hashLength) = ParametersOf(algorithm);
				byte[] mHash = CryptographicOperations.HashData(hash, message);
				byte[] salt = padding == RSASignaturePadding.Pss ? CreateDeterministicSource(hashLength) : [];
				byte[] encodedMessage = padding == RSASignaturePadding.Pss ? EncodePss(bits, hash, mHash, salt) : EncodePkcs1(length, DigestInfo(hash, mHash));
				byte[] expected = RawSign(parameters, encodedMessage);
				byte[] signature = CreateGuardedBuffer(0, length);
				int written = key.Sign(algorithm, message, salt, signature);

				await AssertOutput(signature, expected, written);
				await Assert.That(key.Verify(algorithm, message, expected)).IsTrue().Because($"{@case}, {algorithm}");

				if (padding == RSASignaturePadding.Pss)
				{
					await Assert.That(Sign(key, algorithm, message)).IsNotEquivalentTo(expected, CollectionOrdering.Matching).Because($"{@case}, {algorithm}");
				}
				else
				{
					await Assert.That(Sign(key, algorithm, message)).IsEquivalentTo(expected, CollectionOrdering.Matching).Because($"{@case}, {algorithm}");
				}
			}
		}
	}

	// The internal Sign with a given salt, for known-answer tests, rejects a salt of the wrong length before anything is written.
	[Test]
	public async Task GivenSaltsMustFit()
	{
		using RsaKey key = ImportKey();
		byte[] destination = CreateGuardedBuffer(0, key.GetMaxSignatureLength(SignatureAlgorithm.RsaPssSha256));
		byte[] message = CreateDeterministicSource(10);

		using (Assert.Multiple())
		{
			await Assert.That(() => key.Sign(SignatureAlgorithm.RsaPssSha256, message, new byte[31], destination)).Throws<ArgumentException>().WithParameterName("salt");
			await Assert.That(() => key.Sign(SignatureAlgorithm.RsaPssSha256, message, new byte[33], destination)).Throws<ArgumentException>().WithParameterName("salt");
			await Assert.That(() => key.Sign(SignatureAlgorithm.RsaPkcs1Sha256, message, new byte[1], destination)).Throws<ArgumentException>().WithParameterName("salt");
			await Assert.That(destination).All(static value => value is DestinationSentinel);
		}
	}

	[Test]
	public async Task SignsAndVerifiesConcurrently()
	{
		using RsaKey key = ImportKey();
		byte[] message = CreateDeterministicSource(64);
		int failures = 0;

		Parallel.For(0, 4 * Algorithms.Length * Math.Max(4, Environment.ProcessorCount / 4), i =>
		{
			SignatureAlgorithm algorithm = Algorithms[i % Algorithms.Length];
			byte[] signature = Sign(key, algorithm, message);

			if (!key.Verify(algorithm, message, signature) || key.Verify(algorithm, Flip(message, i % message.Length), signature))
			{
				Interlocked.Increment(ref failures);
			}
		});

		await Assert.That(failures).IsZero();
	}

	[Test]
	public async Task DisposedInstancesThrow()
	{
		RsaKey key = ImportKey();
		byte[] destination = new byte[key.RsaPrivateKeyLength];
		key.Dispose();
		key.Dispose();

		using (Assert.Multiple())
		{
			await Assert.That(() => key.ModulusBits).ThrowsExactly<ObjectDisposedException>();
			await Assert.That(() => key.RsaPublicKeyLength).ThrowsExactly<ObjectDisposedException>();
			await Assert.That(() => key.RsaPrivateKeyLength).ThrowsExactly<ObjectDisposedException>();
			await Assert.That(() => key.ExportRsaPublicKey(destination)).ThrowsExactly<ObjectDisposedException>();
			await Assert.That(() => key.ExportRsaPrivateKey(destination)).ThrowsExactly<ObjectDisposedException>();
			await Assert.That(() => key.Sign(SignatureAlgorithm.RsaPssSha256, [], new byte[32], destination)).ThrowsExactly<ObjectDisposedException>();
		}
	}

	// Miller-Rabin with the first 32 primes as bases.
	private static bool IsProbablePrime(BigInteger n)
	{
		BigInteger d = n - 1;
		int s = 0;

		while (d.IsEven)
		{
			d >>= 1;
			++s;
		}

		int[] bases = [.. Enumerable.Range(2, 130).Where(static i => Enumerable.Range(2, i - 2).All(j => i % j is not 0)).Take(32)];

		foreach (int a in bases)
		{
			BigInteger x = BigInteger.ModPow(a, d, n);

			if (x.IsOne || x == n - 1)
			{
				continue;
			}

			bool composite = true;

			for (int i = 1; i < s && composite; ++i)
			{
				x = BigInteger.ModPow(x, 2, n);
				composite = x != n - 1;
			}

			if (composite)
			{
				return false;
			}
		}

		return true;
	}
}
