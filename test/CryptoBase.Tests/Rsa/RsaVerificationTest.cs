using CryptoBase.Abstractions.Signatures;
using CryptoBase.Rsa;
using CryptoBase.X509;
using System.Numerics;
using System.Security.Cryptography;
using static CryptoBase.Tests.Rsa.RsaTestUtils;
using static CryptoBase.Tests.TestUtils;
using static CryptoBase.Tests.X509.X509TestUtils;

namespace CryptoBase.Tests.Rsa;

[InheritsTests]
internal sealed class RsaVerificationTest() : RsaVerificationTest<RsaKey>(PssExamples[1].Key, PssExamples[2].Key, static (n, e) => RsaKey.ImportRsaPublicKey(RsaPublicKey(n, e)), RandomNumberGenerator.GetBytes);

[InheritsTests]
internal sealed class PlatformRsaVerificationTest() : RsaVerificationTest<PlatformRsaKey>(Parameters1025, Parameters1026, static (n, e) => PlatformRsaKey.ImportSubjectPublicKeyInfo(RsaSubjectPublicKeyInfo(n, e)), CreateDeterministicSource)
{
	// RSAPrivateKey (RFC 8017, Appendix A.1.2) of 1025 bits, so that emLen = k − 1 for RSASSA-PSS, and of 1026 bits, so that emBits leaves 7 bits of EM unused.
	private const string Key1025 = "MIICXAIBAAKBgQHRW6qTT3FttewNs0udSu/tyFTyUR2TslWZBMMOMWbZIT4n0pswTJ0LLuhvrx36G1RIbddTzOyQ19jmuYHxs6b4PMuQPqjiZczew3aPHFHi3Fe8v3sbNrI0tyn6QfqhGQ7fjr0MeYNd00Po9zz4Wh02UUxZEdtRoq8F7dt0xgWcawIDAQABAoGAFUQ+KFtCEMR2lC20b+zDyDcWgrhoRJ6qwMJx840YaSXWxFUgmHV329H591imYw6qrGCwrXi4+umSVQD3SkdugtnaYYVkw2JGWjg7gpH12cT/pBFGouiu0R1pXxu+ieCsN9ku/tTTjlZr7ri1wBeYcCNOnzJHn0KKp72VBUZMgmkCQQH3ZSNFM2Kfw5tbJpVNxHpydweHLYvNBRn8rXB9JoFFyY2x7B4sYqpwSN5a4Yy7Kby51Xr9Ja0K+j/sAKX2wvPPAkEA7KgKA0OvjSHAqjzCuGDQBevmSkc4HV6nqJSZDyMi4mRNje9xxz1SM9xCB5bB7AFCZWVjLNRIWahw2mKkIUAIpQJANXXYOREr+Cud5CBE2u1y05Uwh3qezjcse1kwCRp9wBuXoL2itrQDxcj3VE9/0qCsGlBBr4DAz9mj0DyBY6NwoQJAWvRqhL6q5e8nAUbA/+QVj3EO3VVp97+9aElUWkEC00gBlp+EdzLWOSBaMFh8x5vkTNwetcgQ1oSqewSWWEEoEQJBAItH6YuoaYqGxECDZ0Utpj2f7iMjvMo7A5CayliQjidupdm9PlSzJxv/bmoGh0Y1sXq5gUtuN8WWuDUMPWtZIcU=";

	private const string Key1026 = "MIICXwIBAAKBgQONBoWcTTQrxwl6Q0VQ1jJFT+LrwEfuPobdakVhdumar9Ir3WeTMf+yks/5FW3Fqy4+DSv/2Ph2NS2r53TniVWHDV2RxngvrrQzt4XGxL3zkYezbqhHVbC29NzPYRtA4TPi8wHIhz5qpVGIfaV1BoT6/HoTnTCde+LXyXxcVkWF4QIDAQABAoGBAyvySWGlLBZ2QCbu83kS+fAjPQNqylUpkHkxNSurdVlv9oCr0JoPrN8qd4168IQBNNrEFSr/+F5Nfa/wm+E8MB+Ew48rd1EwDGsY+pPKcId1cyB7ki4gPV8tmJ9MAShm6edMFERjgb+uQYD22p7r+0jXGbfC9L1pVhdoz0UgThBJAkEB+ThnGWs1bdwKy9vWCrMWgKQQKAkwUlPJfb+s+YlWcLS54/wbUU7mUWizvB419SUoSNoKQipsA3fEUTUkA5q26wJBAcycqTuSchLiK2YAfezQcAqfyrXoj7rZLG1B5ozCBzuCZUlu0w69/UGZFZVIJEQezptMftFIZv1XH0POJKLyG2MCQQDYabG4MLVVVuGFC6k3Mhmchyqoi68YRO3VoMqOpabSZogOQcrN3HdKPghnt6UzWnRUKJomV5enMKF2i8XeiWJ7AkEBloBT4l02C3BK+LRKberuVpH7JlteLXpoeOwF+gdqtpw3o30JCyOlFHVz1NFcIDpIAEqcSTrqmX5/+yk8sAmXHQJBALuvzSDY3CyPtiu6l3vAYDInvhFMQs3GBPwm5x0hU8amc2RXohThj9ZAS+QNeBRFb6aaj5a4ZmXWBJQc38d+hZ4=";

	private static readonly RSAParameters Parameters1025 = ParseRsaPrivateKey(Convert.FromBase64String(Key1025));
	private static readonly RSAParameters Parameters1026 = ParseRsaPrivateKey(Convert.FromBase64String(Key1026));
}

internal abstract class RsaVerificationTest<TKey>(RSAParameters key1025, RSAParameters key1026, Func<BigInteger, BigInteger, TKey> import, Func<int, byte[]> createSalt) where TKey : class, ISignatureKey
{
	// RFC 8017, Sec. 9.1.2, for keys whose EM fills its bytes but for one bit (2048), whose EM is a byte shorter than the modulus (1025), and whose EM leaves 7 bits unused (1026).
	[Test]
	[MatrixDataSource]
	public async Task PssVerificationFollowsRfc8017([Matrix(2048, 1025, 1026)] int bits)
	{
		RSAParameters parameters = KeyOf(bits);
		BigInteger modulus = Os2Ip(parameters.Modulus);
		int length = (bits + 7) / 8;
		using TKey key = import(modulus, Os2Ip(parameters.Exponent));
		byte[] message = "message"u8.ToArray();
		byte[] mHash = SHA256.HashData(message);
		int zeroBits = 8 * ((bits + 6) / 8) - (bits - 1);
		List<(string Case, byte[] EncodedMessage)> invalid =
		[
			("salt of 0 bytes", EncodePss(bits, HashAlgorithmName.SHA256, mHash, [])),
			("salt of 20 bytes", EncodePss(bits, HashAlgorithmName.SHA256, mHash, createSalt(20))),
			("salt of 33 bytes", EncodePss(bits, HashAlgorithmName.SHA256, mHash, createSalt(33))),
			("trailer field 0xCC", EncodePss(bits, HashAlgorithmName.SHA256, mHash, createSalt(32), trailer: 0xCC)),
			("MGF1 with SHA-1", EncodePss(bits, HashAlgorithmName.SHA256, mHash, createSalt(32), maskHash: HashAlgorithmName.SHA1)),
			("0x02 after the padding", EncodePss(bits, HashAlgorithmName.SHA256, mHash, createSalt(32), changeDb: static db => db[^33] = 0x02)),
			("nonzero padding", EncodePss(bits, HashAlgorithmName.SHA256, mHash, createSalt(32), changeDb: static db => db[1] = 0x01)),
			("another message", EncodePss(bits, HashAlgorithmName.SHA256, SHA256.HashData("massage"u8), createSalt(32))),
			("SHA-384", EncodePss(bits, HashAlgorithmName.SHA384, SHA384.HashData(message), createSalt(32))),
			("RSASSA-PKCS1-v1_5", EncodePkcs1((bits + 6) / 8, DigestInfo(HashAlgorithmName.SHA256, mHash))),
		];

		if (zeroBits > 0)
		{
			// The lowest of the bits that must be zero (step 6), in an EM below the modulus, so that a signature gives it.
			byte topBit = (byte)(0x80 >> zeroBits - 1);
			byte[] salt = createSalt(32);
			byte initial = salt[0];
			byte[] encodedMessage;

			do
			{
				++salt[0];
				encodedMessage = EncodePss(bits, HashAlgorithmName.SHA256, mHash, salt, topBits: topBit);
			}
			while (salt[0] != initial && Os2Ip(encodedMessage) >= modulus);

			await Assert.That(Os2Ip(encodedMessage)).IsLessThan(modulus);
			invalid.Add(("a bit beyond emBits", encodedMessage));
		}

		byte[] valid = RawSign(parameters, EncodePss(bits, HashAlgorithmName.SHA256, mHash, createSalt(32)));

		using (Assert.Multiple())
		{
			await Assert.That(key.Verify(SignatureAlgorithm.RsaPssSha256, message, valid)).IsTrue();

			foreach ((string @case, byte[] encodedMessage) in invalid)
			{
				await Assert.That(key.Verify(SignatureAlgorithm.RsaPssSha256, message, RawSign(parameters, encodedMessage))).IsFalse().Because(@case);
			}

			// A message representative of k bytes does not fit an EM one byte shorter (RFC 8017, Sec. 8.1.2, step 2c), and one at or above the modulus is out of range (step 2b).
			if (bits is 1025)
			{
				await Assert.That(key.Verify(SignatureAlgorithm.RsaPssSha256, message, I2Osp(modulus - 1, length))).IsFalse();
			}

			foreach (byte[] signature in (byte[][])[I2Osp(modulus, length), I2Osp(modulus + 1, length), Enumerable.Repeat((byte)0xFF, length).ToArray(), new byte[length], valid.AsSpan(1).ToArray(), [0x00, .. valid], []])
			{
				await Assert.That(key.Verify(SignatureAlgorithm.RsaPssSha256, message, signature)).IsFalse().Because(Convert.ToHexString(signature.AsSpan(0, Math.Min(4, signature.Length))));
			}
		}

		if (bits is 2048)
		{
			using RSA bcl = CreateBclKey();
			await Assert.That(bcl.VerifyData(message, valid, HashAlgorithmName.SHA256, RSASignaturePadding.Pss)).IsTrue();
		}
	}

	// RFC 8017, Sec. 8.2.2: the encoded message must equal EMSA-PKCS1-V1_5-ENCODE of the message, whose DigestInfo has NULL or absent parameters (RFC 5246, Sec. 4.7).
	[Test]
	[MatrixDataSource]
	public async Task Pkcs1VerificationComparesTheWholeEncoding([Matrix(2048, 1025)] int bits)
	{
		RSAParameters parameters = KeyOf(bits);
		BigInteger modulus = Os2Ip(parameters.Modulus);
		int length = (bits + 7) / 8;
		using TKey key = import(modulus, Os2Ip(parameters.Exponent));
		byte[] message = "message"u8.ToArray();
		byte[] digest = SHA256.HashData(message);
		byte[] digestInfo = DigestInfo(HashAlgorithmName.SHA256, digest);
		byte[] withoutNull = DigestInfo(HashAlgorithmName.SHA256, digest, nullParameters: false);
		byte[] valid = EncodePkcs1(length, digestInfo);
		(string Case, byte[] EncodedMessage)[] invalid =
		[
			("DigestInfo without parameters, with a long-form length", EncodePkcs1(length, WithRedundantLengthByte(withoutNull))),
			("DigestInfo with a long-form length", EncodePkcs1(length, WithRedundantLengthByte(digestInfo))),
			("DigestInfo of SHA-384", EncodePkcs1(length, DigestInfo(HashAlgorithmName.SHA384, SHA384.HashData(message)))),
			("DigestInfo of SHA-256 with a hash of SHA-384's length", EncodePkcs1(length, Sequence(Sequence(Oid(HashOid(HashAlgorithmName.SHA256)), [0x05, 0x00]), Tlv(0x04, SHA384.HashData(message))))),
			("hash of another message", EncodePkcs1(length, DigestInfo(HashAlgorithmName.SHA256, SHA256.HashData("massage"u8)))),
			("block type 2", [.. valid.AsSpan(0, 1), 0x02, .. valid.AsSpan(2)]),
			("0xFE in the padding", [.. valid.AsSpan(0, 5), 0xFE, .. valid.AsSpan(6)]),
			("no separator", [.. valid.AsSpan(0, length - digestInfo.Length - 1), 0xFF, .. digestInfo]),
			("padding cut short by a garbage byte", [0x00, 0x01, .. Enumerable.Repeat((byte)0xFF, length - digestInfo.Length - 5), 0x00, 0x00, 0x00, .. digestInfo]),
			("no leading zero byte", [.. valid.AsSpan(1), 0x00]),
			("RSASSA-PSS", EncodePss(bits, HashAlgorithmName.SHA256, digest, createSalt(32))),
		];

		using (Assert.Multiple())
		{
			await Assert.That(key.Verify(SignatureAlgorithm.RsaPkcs1Sha256, message, RawSign(parameters, valid))).IsTrue();
			await Assert.That(key.Verify(SignatureAlgorithm.RsaPkcs1Sha256, message, RawSign(parameters, EncodePkcs1(length, withoutNull)))).IsTrue();
			await Assert.That(key.Verify(SignatureAlgorithm.RsaPkcs1Sha384, message, RawSign(parameters, valid))).IsFalse();

			foreach ((string @case, byte[] encodedMessage) in invalid)
			{
				// An encoding at or above the modulus has no signature.
				if (Os2Ip(encodedMessage) < modulus)
				{
					await Assert.That(key.Verify(SignatureAlgorithm.RsaPkcs1Sha256, message, RawSign(parameters, encodedMessage))).IsFalse().Because(@case);
				}
			}
		}
	}

	private RSAParameters KeyOf(int bits)
	{
		return bits switch
		{
			1025 => key1025,
			1026 => key1026,
			_ => PrivateParameters(bits)
		};
	}
}
