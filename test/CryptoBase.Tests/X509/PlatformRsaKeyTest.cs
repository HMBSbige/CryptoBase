using CryptoBase.Abstractions.Signatures;
using CryptoBase.Tests.Wycheproof;
using CryptoBase.X509;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using static CryptoBase.Tests.Rsa.RsaTestUtils;
using static CryptoBase.Tests.Signatures.SignatureTestUtils;
using static CryptoBase.Tests.TestUtils;
using static CryptoBase.Tests.X509.X509TestUtils;
using RsaKey = CryptoBase.Rsa.RsaKey;

namespace CryptoBase.Tests.X509;

public class PlatformRsaKeyTest
{
	public enum PssBehavior
	{
		Sign,
		Refuse,
		MaximumSalt
	}

	[Test]
	[MatrixDataSource]
	public async Task SignsThroughThePlatformAndVerifiesLikeTheBcl([Matrix(1024, 2048, 3072)] int bits)
	{
		RSA platform = CreateBclKey(bits);
		byte[] subjectPublicKeyInfo = platform.ExportSubjectPublicKeyInfo();
		using RSA bcl = CreateBclKey(bits);
		using PlatformRsaKey key = new(platform);
		using PlatformRsaKey publicKey = PlatformRsaKey.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo);
		byte[] message = CreateDeterministicSource(100);

		using (Assert.Multiple())
		{
			await Assert.That(key.HasPrivateKey).IsTrue();
			await Assert.That(publicKey.HasPrivateKey).IsFalse();
			await Assert.That(ExportSubjectPublicKeyInfo(key)).IsEquivalentTo(subjectPublicKeyInfo, CollectionOrdering.Matching);
			await Assert.That(ExportSubjectPublicKeyInfo(publicKey)).IsEquivalentTo(subjectPublicKeyInfo, CollectionOrdering.Matching);

			foreach (SignatureAlgorithm algorithm in (SignatureAlgorithm[])[.. Enum.GetValues<SignatureAlgorithm>(), 0, (SignatureAlgorithm)int.MaxValue])
			{
				bool supported = MinModulusBits.TryGetValue(algorithm, out int minimum) && bits >= minimum;
				await Assert.That(key.Supports(algorithm)).IsEqualTo(supported).Because(algorithm.ToString());
				await Assert.That(publicKey.Supports(algorithm)).IsEqualTo(supported).Because(algorithm.ToString());
			}

			foreach (SignatureAlgorithm algorithm in Algorithms.Where(key.Supports))
			{
				(HashAlgorithmName hash, RSASignaturePadding padding, _) = ParametersOf(algorithm);
				byte[] signatureOutput = CreateGuardedBuffer(1, key.GetMaxSignatureLength(algorithm));
				int written = key.Sign(algorithm, message, signatureOutput.AsSpan(1));
				byte[] signature = signatureOutput.AsSpan(1, written).ToArray();
				byte[] bclSignature = bcl.SignData(message, hash, padding);

				await Assert.That(key.GetMaxSignatureLength(algorithm)).IsEqualTo((bits + 7) / 8);
				await Assert.That(written).IsEqualTo((bits + 7) / 8);
				await AssertOutput(signatureOutput, 1, signature);
				await Assert.That(bcl.VerifyData(message, signature, hash, padding)).IsTrue().Because(algorithm.ToString());
				await Assert.That(key.Verify(algorithm, message, signature)).IsTrue();
				await Assert.That(publicKey.Verify(algorithm, message, signature)).IsTrue();
				await Assert.That(publicKey.Verify(algorithm, message, bclSignature)).IsTrue();
				await Assert.That(publicKey.Verify(algorithm, Flip(message, 0), signature)).IsFalse();
				await Assert.That(publicKey.Verify(algorithm, message, Flip(signature, signature.Length - 1))).IsFalse();
			}
		}
	}

	// The constructor signs once with RSASSA-PSS and SHA-256;
	// a key that refuses RSASSA-PSS, as some smart cards and TPMs do, or makes it with a salt of another length, here the longest, signs once more with RSASSA-PKCS1-v1_5 and supports that alone.
	[Test]
	[Arguments(PssBehavior.Sign, true, 0)]
	[Arguments(PssBehavior.Refuse, false, 1)]
	[Arguments(PssBehavior.MaximumSalt, false, 1)]
	public async Task TheConstructorFindsWhetherTheKeyMakesRsassaPss(PssBehavior pss, bool makesPss, int pkcs1Signatures)
	{
		TestRsa platform = new(PrivateParameters(), pss);
		using PlatformRsaKey key = new(platform);
		byte[] message = [1, 2, 3];
		using RSA verifier = CreateBclKey();

		using (Assert.Multiple())
		{
			await Assert.That(platform.PssRequests).IsEqualTo(1);
			await Assert.That(platform.Pkcs1Requests).IsEqualTo(pkcs1Signatures);

			foreach (SignatureAlgorithm algorithm in Algorithms)
			{
				await Assert.That(key.Supports(algorithm)).IsEqualTo(makesPss || Pkcs1Algorithms.Contains(algorithm)).Because(algorithm.ToString());
			}

			byte[] signature = Sign(key, SignatureAlgorithm.RsaPkcs1Sha384, message);
			await Assert.That(verifier.VerifyData(message, signature, HashAlgorithmName.SHA384, RSASignaturePadding.Pkcs1)).IsTrue();

			if (!makesPss)
			{
				await Assert.That(() => key.Sign(SignatureAlgorithm.RsaPssSha256, message, new byte[256])).Throws<ArgumentException>().WithParameterName("algorithm");
			}
		}
	}

	// RSACryptoServiceProvider, a key of CryptoAPI, refuses RSASSA-PSS on Windows.
	[Test]
	public async Task CryptoApiKeysSupportRsassaPkcs1Alone()
	{
		if (!OperatingSystem.IsWindows())
		{
			Skip.Test("CryptoAPI keys are on Windows.");
			return;
		}

		RSACryptoServiceProvider platform = new();
		platform.ImportParameters(PrivateParameters());
		using PlatformRsaKey key = new(platform);

		await Assert.That(Algorithms.Where(key.Supports)).IsEquivalentTo(Pkcs1Algorithms, CollectionOrdering.Matching);
	}

	[Test]
	public async Task KeysThatFailToSignAreRefused()
	{
		RSAParameters parameters = PrivateParameters();
		using RSA publicOnly = RSA.Create(new RSAParameters { Modulus = parameters.Modulus, Exponent = parameters.Exponent });
		using TestRsa corrupt = new(parameters, corrupt: true);

		using (Assert.Multiple())
		{
			await Assert.That(() => new PlatformRsaKey(publicOnly)).ThrowsExactly<CryptographicException>();
			await Assert.That(() => new PlatformRsaKey(corrupt)).ThrowsExactly<CryptographicException>();

			// The caller still owns the keys.
			await Assert.That(publicOnly.ExportSubjectPublicKeyInfo()).IsNotEmpty();
			await Assert.That(corrupt.IsDisposed).IsFalse();
			await Assert.That(corrupt.PssRequests + corrupt.Pkcs1Requests).IsEqualTo(2);
		}
	}

	// The caller names the algorithms, and the constructor signs nothing; those that the modulus does not fit are left out.
	[Test]
	public async Task DeclaredAlgorithmsSignNothingUntilSign()
	{
		TestRsa refusing = new(PrivateParameters(), PssBehavior.Refuse);
		using PlatformRsaKey declared = new(refusing, [SignatureAlgorithm.RsaPkcs1Sha256, SignatureAlgorithm.RsaPssSha256, SignatureAlgorithm.RsaPkcs1Sha256]);
		using PlatformRsaKey shortModulus = new(CreateBclKey(1024), [SignatureAlgorithm.RsaPssSha512, SignatureAlgorithm.RsaPssSha384]);
		byte[] destination = CreateGuardedBuffer(0, 256);

		using (Assert.Multiple())
		{
			await Assert.That(refusing.PssRequests + refusing.Pkcs1Requests).IsZero();
			await Assert.That(Algorithms.Where(declared.Supports)).IsEquivalentTo([SignatureAlgorithm.RsaPkcs1Sha256, SignatureAlgorithm.RsaPssSha256], CollectionOrdering.Matching);
			await Assert.That(Algorithms.Where(shortModulus.Supports)).IsEquivalentTo([SignatureAlgorithm.RsaPssSha384], CollectionOrdering.Matching);
			await Assert.That(declared.Verify(SignatureAlgorithm.RsaPkcs1Sha256, [1], Sign(declared, SignatureAlgorithm.RsaPkcs1Sha256, [1]))).IsTrue();

			// The key refuses an algorithm that the caller names, so Sign throws as the device fails, and leaves destination alone.
			await Assert.That(() => declared.Sign(SignatureAlgorithm.RsaPssSha256, [1], destination)).ThrowsExactly<CryptographicException>();
			await Assert.That(destination).All(static value => value is DestinationSentinel);
			await Assert.That(() => declared.Sign(SignatureAlgorithm.RsaPkcs1Sha384, [1], destination)).Throws<ArgumentException>().WithParameterName("algorithm");
		}
	}

	[Test]
	public async Task DeclaredAlgorithmsMustBeRsa()
	{
		using (Assert.Multiple())
		{
			foreach (SignatureAlgorithm algorithm in (SignatureAlgorithm[])[SignatureAlgorithm.EcdsaSha256, SignatureAlgorithm.MLDsa44, 0, SignatureAlgorithm.RsaPkcs1Sha256 + 32, (SignatureAlgorithm)7000])
			{
				using TestRsa platform = new(PrivateParameters());
				await Assert.That(() => new PlatformRsaKey(platform, [SignatureAlgorithm.RsaPkcs1Sha256, algorithm])).Throws<ArgumentException>().WithParameterName("algorithms").Because(algorithm.ToString());
				await Assert.That(platform.IsDisposed).IsFalse();
			}

			await Assert.That(static () => new PlatformRsaKey(null!, Algorithms)).ThrowsExactly<ArgumentNullException>();
		}
	}

	// Each signature is verified before it is returned, so a corrupt one throws and leaves destination alone.
	[Test]
	public async Task SignaturesThatDoNotVerifyThrow()
	{
		using PlatformRsaKey key = new(new TestRsa(PrivateParameters(), corrupt: true), Algorithms);
		byte[] destination = CreateGuardedBuffer(0, 256);

		using (Assert.Multiple())
		{
			foreach (SignatureAlgorithm algorithm in Algorithms)
			{
				await Assert.That(() => key.Sign(algorithm, [1, 2, 3], destination)).ThrowsExactly<CryptographicException>().Because(algorithm.ToString());
			}

			await Assert.That(destination).All(static value => value is DestinationSentinel);
		}
	}

	[Test]
	public async Task PublicKeysVerifyButDoNotSign()
	{
		using RSA platform = CreateBclKey();
		using PlatformRsaKey key = PlatformRsaKey.ImportSubjectPublicKeyInfo(platform.ExportSubjectPublicKeyInfo());
		byte[] destination = CreateGuardedBuffer(0, 256);

		using (Assert.Multiple())
		{
			await Assert.That(() => key.Sign(SignatureAlgorithm.RsaPkcs1Sha256, [1], destination)).ThrowsExactly<InvalidOperationException>();
			await Assert.That(() => key.Sign(SignatureAlgorithm.EcdsaSha256, [1], destination)).Throws<ArgumentException>().WithParameterName("algorithm");
			await Assert.That(() => key.Pkcs8PrivateKeyLength).ThrowsExactly<InvalidOperationException>();
			await Assert.That(() => key.ExportPkcs8PrivateKey(destination)).ThrowsExactly<InvalidOperationException>();
			await Assert.That(destination).All(static value => value is DestinationSentinel);
		}
	}

	[Test]
	public async Task DisposeAlsoDisposesThePlatformKey()
	{
		TestRsa platform = new(PrivateParameters());
		PlatformRsaKey key = new(platform);
		PlatformRsaKey publicKey = PlatformRsaKey.ImportSubjectPublicKeyInfo(ExportSubjectPublicKeyInfo(key));
		byte[] message = [1, 2, 3];
		byte[] signature = Sign(key, SignatureAlgorithm.RsaPssSha256, message);
		key.Dispose();
		key.Dispose();
		publicKey.Dispose();

		using (Assert.Multiple())
		{
			await PlatformKeyTest.AssertDisposed(key, SignatureAlgorithm.RsaPssSha256, message, signature);
			await PlatformKeyTest.AssertDisposed(publicKey, SignatureAlgorithm.RsaPssSha256, message, signature);
			await Assert.That(platform.IsDisposed).IsTrue();
		}
	}

	// Signatures on several threads reach the platform key one at a time: each waits for another to start signing, which the instance must not let happen; verification runs alongside.
	[Test]
	public async Task PassesOneSignatureAtATimeToThePlatformKey()
	{
		ObservedRsa platform = new(PrivateParameters());
		platform.OnSign = () => platform.WaitForSignatures(2, TimeSpan.FromMilliseconds(100));
		using PlatformRsaKey key = new(platform, Algorithms);
		byte[] message = CreateDeterministicSource(64);

		bool[] verified = await Task.WhenAll(Enumerable.Range(0, 4).Select(i => Task.Factory.StartNew(() =>
		{
			SignatureAlgorithm algorithm = Algorithms[i % Algorithms.Length];
			return key.Verify(algorithm, message, Sign(key, algorithm, message));
		}, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default)));

		using (Assert.Multiple())
		{
			await Assert.That(verified).All(static value => value);
			await Assert.That(platform.Signatures).IsEqualTo(4);
			await Assert.That(platform.MaxConcurrentSignatures).IsEqualTo(1);
		}
	}

	// Dispose called while the platform key signs returns only after the signature, so that the platform key is not disposed under it.
	[Test]
	public async Task DisposeWaitsForTheSignatureInProgress()
	{
		using ManualResetEventSlim signing = new();
		using ManualResetEventSlim release = new();
		ObservedRsa platform = new(PrivateParameters());
		platform.OnSign = () =>
		{
			signing.Set();
			release.Wait(TimeSpan.FromSeconds(30));
		};
		PlatformRsaKey key = new(platform, Algorithms);
		using PlatformRsaKey publicKey = PlatformRsaKey.ImportSubjectPublicKeyInfo(ExportSubjectPublicKeyInfo(key));
		byte[] message = CreateDeterministicSource(64);

		Task<byte[]> sign = Task.Factory.StartNew(() => Sign(key, SignatureAlgorithm.RsaPssSha256, message), CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
		bool started = signing.Wait(TimeSpan.FromSeconds(30));
		Task dispose = Task.Factory.StartNew(key.Dispose, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
		bool disposedDuringSignature = dispose.Wait(TimeSpan.FromMilliseconds(200));
		release.Set();
		byte[] signature = await sign;
		await dispose;

		using (Assert.Multiple())
		{
			await Assert.That(started).IsTrue();
			await Assert.That(disposedDuringSignature).IsFalse();
			await Assert.That(platform.DisposedWhileSigning).IsFalse();
			await Assert.That(platform.IsDisposed).IsTrue();
			await Assert.That(publicKey.Verify(SignatureAlgorithm.RsaPssSha256, message, signature)).IsTrue();
		}
	}

	// The modulus must be 512 to 16384 bits long and the public exponent at most 33 bits, which bound the work of verification; otherwise the key must be valid (RFC 8017, Sec. 3.1).
	// RsaKey imports and refuses the same keys.
	[Test]
	public async Task PublicKeysMustBeValidAndWithinTheBounds()
	{
		BigInteger e = 65537;
		(string Case, byte[] SubjectPublicKeyInfo)[] supported =
		[
			("512-bit modulus", RsaSubjectPublicKeyInfo(Modulus(512), e)),
			("16384-bit modulus", RsaSubjectPublicKeyInfo(Modulus(16384), e)),
			("exponent 3", RsaSubjectPublicKeyInfo(Modulus(2048), 3)),
			("33-bit exponent", RsaSubjectPublicKeyInfo(Modulus(2048), (BigInteger.One << 33) - 1)),
		];
		(string Case, byte[] SubjectPublicKeyInfo)[] unsupported =
		[
			("511-bit modulus", RsaSubjectPublicKeyInfo(Modulus(511), e)),
			("16385-bit modulus", RsaSubjectPublicKeyInfo(Modulus(16385), e)),
			("34-bit exponent", RsaSubjectPublicKeyInfo(Modulus(2048), (BigInteger.One << 33) + 1)),
		];
		(string Case, byte[] SubjectPublicKeyInfo)[] invalid =
		[
			("even modulus", RsaSubjectPublicKeyInfo(Modulus(2048) - 1, e)),
			("negative modulus", RsaSubjectPublicKeyInfo(-Modulus(2048), e)),
			("zero modulus", RsaSubjectPublicKeyInfo(0, e)),
			("exponent 1", RsaSubjectPublicKeyInfo(Modulus(2048), 1)),
			("even exponent", RsaSubjectPublicKeyInfo(Modulus(2048), 65536)),
			("negative exponent", RsaSubjectPublicKeyInfo(Modulus(2048), -e)),
			("rsaEncryption without parameters", RsaSubjectPublicKeyInfo(Modulus(2048), e, Sequence(Oid("1.2.840.113549.1.1.1")))),
			("rsaEncryption with other parameters", RsaSubjectPublicKeyInfo(Modulus(2048), e, Sequence(Oid("1.2.840.113549.1.1.1"), [0x04, 0x00]))),
			("id-ecPublicKey", RsaSubjectPublicKeyInfo(Modulus(2048), e, Sequence(Oid("1.2.840.10045.2.1"), Oid("1.2.840.10045.3.1.7")))),
			("trailing byte", [.. RsaSubjectPublicKeyInfo(Modulus(2048), e), 0x00]),
			("RSAPublicKey with a third INTEGER", Sequence(RsaEncryption, Tlv(0x03, [0x00], Sequence(Integer(Modulus(2048)), Integer(e), Integer(e))))),
			("RSAPublicKey with a trailing byte", Sequence(RsaEncryption, Tlv(0x03, [0x00], [.. Sequence(Integer(Modulus(2048)), Integer(e)), 0x00]))),
			("long-form length", WithRedundantLengthByte(RsaSubjectPublicKeyInfo(Modulus(2048), e))),
			("RSASSA-PSS parameters that are not RSASSA-PSS-params", Sequence(Sequence(Oid("1.2.840.113549.1.1.10"), [0x05, 0x00]), Tlv(0x03, [0x00], Sequence(Integer(Modulus(2048)), Integer(e))))),
		];

		using (Assert.Multiple())
		{
			foreach ((string @case, byte[] subjectPublicKeyInfo) in supported)
			{
				using PlatformRsaKey key = PlatformRsaKey.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo);
				await Assert.That(ExportSubjectPublicKeyInfo(key)).IsEquivalentTo(subjectPublicKeyInfo, CollectionOrdering.Matching).Because(@case);
				await Assert.That(key.Verify(SignatureAlgorithm.RsaPkcs1Sha256, [1], CreateDeterministicSource(key.GetMaxSignatureLength(SignatureAlgorithm.RsaPkcs1Sha256)))).IsFalse().Because(@case);
				using RsaKey rsaKey = RsaKey.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo);
				await Assert.That(Algorithms.Where(rsaKey.Supports)).IsEquivalentTo(Algorithms.Where(key.Supports), CollectionOrdering.Matching).Because(@case);
			}

			foreach ((string @case, byte[] subjectPublicKeyInfo) in unsupported)
			{
				await Assert.That(() => PlatformRsaKey.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo)).ThrowsExactly<NotSupportedException>().Because(@case);
				await Assert.That(() => RsaKey.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo)).ThrowsExactly<NotSupportedException>().Because(@case);
			}

			foreach ((string @case, byte[] subjectPublicKeyInfo) in invalid)
			{
				await Assert.That(() => PlatformRsaKey.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo)).Throws<ArgumentException>().WithParameterName("source").Because(@case);
				await Assert.That(() => RsaKey.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo)).Throws<ArgumentException>().WithParameterName("source").Because(@case);
			}
		}
	}

	// A platform key is held to the same rules, and stays with the caller when it breaks them.
	[Test]
	public async Task PlatformKeysMustBeValidAndWithinTheBounds()
	{
		(string Case, BigInteger Modulus, BigInteger Exponent, Type Exception)[] cases =
		[
			("511-bit modulus", Modulus(511), 65537, typeof(NotSupportedException)),
			("16385-bit modulus", Modulus(16385), 65537, typeof(NotSupportedException)),
			("34-bit exponent", Modulus(2048), (BigInteger.One << 33) + 1, typeof(NotSupportedException)),
			("even modulus", Modulus(2048) - 1, 65537, typeof(ArgumentException)),
			("even exponent", Modulus(2048), 65536, typeof(ArgumentException)),
			("exponent 1", Modulus(2048), 1, typeof(ArgumentException)),
		];

		using (Assert.Multiple())
		{
			foreach ((string @case, BigInteger modulus, BigInteger exponent, Type exception) in cases)
			{
				using TestRsa platform = new(new RSAParameters { Modulus = modulus.ToByteArray(true, true), Exponent = exponent.ToByteArray(true, true) });

				if (exception == typeof(NotSupportedException))
				{
					await Assert.That(() => new PlatformRsaKey(platform)).ThrowsExactly<NotSupportedException>().Because(@case);
					await Assert.That(() => new PlatformRsaKey(platform, Algorithms)).ThrowsExactly<NotSupportedException>().Because(@case);
				}
				else
				{
					await Assert.That(() => new PlatformRsaKey(platform)).Throws<ArgumentException>().WithParameterName("key").Because(@case);
					await Assert.That(() => new PlatformRsaKey(platform, Algorithms)).Throws<ArgumentException>().WithParameterName("key").Because(@case);
				}

				await Assert.That(platform.IsDisposed).IsFalse();
			}
		}
	}

	[Test]
	[MatrixDataSource]
	public async Task TheModulusDecidesTheAlgorithms([Matrix(512, 521, 522, 616, 617, 744, 745, 777, 778, 1033, 1034)] int bits)
	{
		using PlatformRsaKey key = PlatformRsaKey.ImportSubjectPublicKeyInfo(RsaSubjectPublicKeyInfo(Modulus(bits), 65537));

		await Assert.That(Algorithms.Where(key.Supports)).IsEquivalentTo(Algorithms.Where(algorithm => bits >= MinModulusBits[algorithm]), CollectionOrdering.Matching);
	}

	// An id-RSASSA-PSS key signs with RSASSA-PSS alone; with parameters, only with their hash and MGF1 with it, and a salt at least as long as their saltLength (RFC 4055, Sec. 3.3).
	// RsaKey imports and refuses the same keys.
	[Test]
	public async Task RsassaPssKeysAllowWhatTheirParametersAllow()
	{
		(string Case, byte[] Algorithm, SignatureAlgorithm[] Allowed)[] supported =
		[
			("no parameters", RsassaPssIdentifier(withParameters: false), PssAlgorithms),
			("SHA-256", RsassaPssIdentifier(), [SignatureAlgorithm.RsaPssSha256]),
			("SHA-384", RsassaPssIdentifier(hash: Sha384Oid, maskHash: Sha384Oid, saltLength: 48), [SignatureAlgorithm.RsaPssSha384]),
			("SHA-512", RsassaPssIdentifier(hash: Sha512Oid, maskHash: Sha512Oid, saltLength: 64), [SignatureAlgorithm.RsaPssSha512]),
			("default saltLength of 20", RsassaPssIdentifier(saltLength: null), [SignatureAlgorithm.RsaPssSha256]),
			("saltLength 0", RsassaPssIdentifier(saltLength: 0), [SignatureAlgorithm.RsaPssSha256]),
			("absent hash parameters", RsassaPssIdentifier(nullParameters: false, maskNullParameters: false), [SignatureAlgorithm.RsaPssSha256]),
			("explicit trailer field", RsassaPssIdentifier(trailerField: 1), [SignatureAlgorithm.RsaPssSha256]),
		];
		(string Case, byte[] Algorithm)[] unsupported =
		[
			("saltLength longer than the hash", RsassaPssIdentifier(saltLength: 33)),
			("default hash, SHA-1", RsassaPssIdentifier(hash: null)),
			("default mask generation function, MGF1 with SHA-1", RsassaPssIdentifier(maskHash: null)),
			("MGF1 with another hash", RsassaPssIdentifier(hash: Sha512Oid, saltLength: 64)),
			("SHA-1", RsassaPssIdentifier(hash: "1.3.14.3.2.26", maskHash: "1.3.14.3.2.26", saltLength: 20)),
			("another mask generation function", RsassaPssIdentifier(maskGenerationFunction: "1.2.840.113549.1.1.99")),
			("trailer field 2", RsassaPssIdentifier(trailerField: 2)),
			("negative saltLength", RsassaPssIdentifier(saltLength: -1)),
		];
		BigInteger modulus = Modulus(2048);

		using (Assert.Multiple())
		{
			foreach ((string @case, byte[] algorithm, SignatureAlgorithm[] allowed) in supported)
			{
				byte[] subjectPublicKeyInfo = RsaSubjectPublicKeyInfo(modulus, 65537, algorithm);
				using PlatformRsaKey key = PlatformRsaKey.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo);
				await Assert.That(Algorithms.Where(key.Supports)).IsEquivalentTo(allowed, CollectionOrdering.Matching).Because(@case);
				await Assert.That(ExportSubjectPublicKeyInfo(key)).IsEquivalentTo(subjectPublicKeyInfo, CollectionOrdering.Matching).Because(@case);
				using RsaKey rsaKey = RsaKey.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo);
				await Assert.That(Algorithms.Where(rsaKey.Supports)).IsEquivalentTo(allowed, CollectionOrdering.Matching).Because(@case);
				await Assert.That(ExportSubjectPublicKeyInfo(rsaKey)).IsEquivalentTo(subjectPublicKeyInfo, CollectionOrdering.Matching).Because(@case);
			}

			foreach ((string @case, byte[] algorithm) in unsupported)
			{
				byte[] subjectPublicKeyInfo = RsaSubjectPublicKeyInfo(modulus, 65537, algorithm);
				await Assert.That(() => PlatformRsaKey.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo)).ThrowsExactly<NotSupportedException>().Because(@case);
				await Assert.That(() => RsaKey.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo)).ThrowsExactly<NotSupportedException>().Because(@case);
			}
		}
	}

	// Wycheproof RSASSA-PKCS1-v1_5 and RSASSA-PSS vectors.
	// A vector verifies only with the SignatureAlgorithm of its hash, MGF1 with the same hash and a salt as long as the hash: in a group with another salt length, only the invalid vector that the file made with a salt as long as the hash.
	// An id-RSASSA-PSS key with parameters is supported if they allow such an algorithm (RFC 4055, Sec. 3.3).
	// The acceptable vectors, whose DigestInfo lacks the NULL parameters, verify.
	[Test]
	[Arguments("rsa_signature_2048_sha256_test.json")]
	[Arguments("rsa_signature_2048_sha384_test.json")]
	[Arguments("rsa_signature_2048_sha512_test.json")]
	[Arguments("rsa_signature_3072_sha256_test.json")]
	[Arguments("rsa_signature_3072_sha384_test.json")]
	[Arguments("rsa_signature_3072_sha512_test.json")]
	[Arguments("rsa_signature_4096_sha256_test.json")]
	[Arguments("rsa_signature_4096_sha384_test.json")]
	[Arguments("rsa_signature_4096_sha512_test.json")]
	[Arguments("rsa_signature_8192_sha256_test.json")]
	[Arguments("rsa_signature_8192_sha384_test.json")]
	[Arguments("rsa_signature_8192_sha512_test.json")]
	[Arguments("rsa_pss_2048_sha1_mgf1_20_params_test.json")]
	[Arguments("rsa_pss_2048_sha256_mgf1_0_params_test.json")]
	[Arguments("rsa_pss_2048_sha256_mgf1_0_test.json")]
	[Arguments("rsa_pss_2048_sha256_mgf1_32_params_test.json")]
	[Arguments("rsa_pss_2048_sha256_mgf1_32_test.json")]
	[Arguments("rsa_pss_2048_sha256_mgf1sha1_20_test.json")]
	[Arguments("rsa_pss_2048_sha384_mgf1_48_test.json")]
	[Arguments("rsa_pss_2048_sha512_mgf1sha256_32_params_test.json")]
	[Arguments("rsa_pss_3072_sha256_mgf1_32_params_test.json")]
	[Arguments("rsa_pss_3072_sha256_mgf1_32_test.json")]
	[Arguments("rsa_pss_4096_sha256_mgf1_32_test.json")]
	[Arguments("rsa_pss_4096_sha384_mgf1_48_test.json")]
	[Arguments("rsa_pss_4096_sha512_mgf1_32_params_test.json")]
	[Arguments("rsa_pss_4096_sha512_mgf1_32_test.json")]
	[Arguments("rsa_pss_4096_sha512_mgf1_64_params_test.json")]
	[Arguments("rsa_pss_4096_sha512_mgf1_64_test.json")]
	[Arguments("rsa_pss_misc_params_test.json")]
	[Arguments("rsa_pss_misc_test.json")]
	public async Task WycheproofVectorsVerify(string fileName)
	{
		int groups = 0;

		using (Assert.Multiple())
		{
			// The vectors of a group share its SubjectPublicKeyInfo.
			foreach (IGrouping<byte[], RsaSignatureTestVector> group in WycheproofVectors.Load<RsaVerifyTestGroup, RsaSignatureTestVector>(fileName).GroupBy(static vector => vector.PublicKeyDer))
			{
				RsaSignatureTestVector first = group.First();
				bool pss = first.GroupType is not "RsassaPkcs1Verify";
				(SignatureAlgorithm algorithm, int hashLength) = WycheproofAlgorithm(first.Sha, pss);
				bool sameHashes = !pss || first.MgfSha == first.Sha;
				int saltLength = first.SaltLength ?? 0;
				string context = $"{fileName}, group of {first.Sha} {(pss ? $"{first.MgfSha} {saltLength}" : "")}";
				++groups;

				if (first.GroupType is "RsassaPssWithParametersVerify" && !(algorithm is not 0 && sameHashes && saltLength <= hashLength))
				{
					await Assert.That(() => PlatformRsaKey.ImportSubjectPublicKeyInfo(group.Key)).ThrowsExactly<NotSupportedException>().Because(context);
					continue;
				}

				using PlatformRsaKey key = PlatformRsaKey.ImportSubjectPublicKeyInfo(group.Key);

				if (algorithm is 0)
				{
					continue;
				}

				SignatureAlgorithm[] expectedAlgorithms = first.GroupType is "RsassaPssWithParametersVerify" ? [algorithm] : Algorithms;
				await Assert.That(Algorithms.Where(key.Supports)).IsEquivalentTo(expectedAlgorithms, CollectionOrdering.Matching).Because(context);

				foreach (RsaSignatureTestVector vector in group)
				{
					bool expected = sameHashes && (!pss || saltLength == hashLength ? vector.Result is WycheproofResult.Valid or WycheproofResult.Acceptable : vector.Comment == $"s_len changed to {hashLength}");

					if (vector.Result is WycheproofResult.Acceptable)
					{
						await Assert.That(vector.Flags).IsEquivalentTo(["MissingNull"]).Because(vector.ToString());
					}

					await Assert.That(key.Verify(algorithm, vector.Msg, vector.Sig)).IsEqualTo(expected).Because(vector.ToString());
				}
			}

			await Assert.That(groups).IsGreaterThan(0);
		}
	}

	// The RSA signature files of Wycheproof: RSASSA-PKCS1-v1_5 generation and verification, and RSASSA-PSS verification.
	public static IEnumerable<string> WycheproofSignatureFiles()
	{
		return Directory.EnumerateFiles(WycheproofVectors.VectorsDirectory, "rsa_*_test.json")
			.Select(Path.GetFileName)
			.OfType<string>()
			.Where(static fileName => fileName.StartsWith("rsa_signature_", StringComparison.Ordinal) || fileName.StartsWith("rsa_pss_", StringComparison.Ordinal) || fileName.EndsWith("_sig_gen_test.json", StringComparison.Ordinal))
			.Order(StringComparer.Ordinal);
	}

	// PlatformRsaKey and RsaKey import the same keys of every vector, or both throw the same exception, support the same algorithms, export the same SubjectPublicKeyInfo, and verify each signature alike with the algorithm of its group where they support it, and otherwise with one that they do.
	[Test]
	[MethodDataSource(nameof(WycheproofSignatureFiles))]
	public async Task VerifiesWycheproofVectorsAsRsaKeyDoes(string fileName)
	{
		IEnumerable<RsaSignatureTestVector> vectors = fileName.EndsWith("_sig_gen_test.json", StringComparison.Ordinal)
			? WycheproofVectors.Load<RsaSignTestGroup, RsaSignatureTestVector>(fileName)
			: WycheproofVectors.Load<RsaVerifyTestGroup, RsaSignatureTestVector>(fileName);
		List<string> differences = [];
		int groups = 0;

		// The vectors of a group share its SubjectPublicKeyInfo.
		foreach (IGrouping<byte[], RsaSignatureTestVector> group in vectors.GroupBy(static vector => vector.PublicKeyDer))
		{
			string context = $"{fileName}, {group.First()}";
			++groups;
			(PlatformRsaKey? platformKey, Type? platformException) = Import(static subjectPublicKeyInfo => PlatformRsaKey.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo), group.Key);
			(RsaKey? key, Type? exception) = Import(static subjectPublicKeyInfo => RsaKey.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo), group.Key);

			using (platformKey)
			using (key)
			{
				if (platformKey is null || key is null)
				{
					if (platformException != exception)
					{
						differences.Add($"{context}: PlatformRsaKey {platformException?.Name ?? "imports"}, RsaKey {exception?.Name ?? "imports"}");
					}

					continue;
				}

				SignatureAlgorithm[] algorithms = [.. Algorithms.Where(platformKey.Supports)];

				if (!algorithms.SequenceEqual(Algorithms.Where(key.Supports)))
				{
					differences.Add($"{context}: PlatformRsaKey supports [{string.Join(", ", algorithms)}], RsaKey [{string.Join(", ", Algorithms.Where(key.Supports))}]");
				}

				if (!ExportSubjectPublicKeyInfo(platformKey).AsSpan().SequenceEqual(ExportSubjectPublicKeyInfo(key)))
				{
					differences.Add($"{context}: the SubjectPublicKeyInfo differs");
				}

				if (algorithms is [])
				{
					continue;
				}

				foreach (RsaSignatureTestVector vector in group)
				{
					SignatureAlgorithm own = WycheproofAlgorithm(vector.Sha, vector.GroupType.StartsWith("RsassaPss", StringComparison.Ordinal)).Algorithm;
					SignatureAlgorithm algorithm = algorithms.Contains(own) ? own : algorithms[0];
					bool platform = platformKey.Verify(algorithm, vector.Msg, vector.Sig);

					if (platform != key.Verify(algorithm, vector.Msg, vector.Sig))
					{
						differences.Add($"{vector}, {algorithm}: PlatformRsaKey {platform}, RsaKey {!platform}");
					}
				}
			}
		}

		using (Assert.Multiple())
		{
			await Assert.That(groups).IsGreaterThan(0);
			await Assert.That(differences).IsEmpty().Because(string.Join(Environment.NewLine, differences.Take(20)));
		}

		static (T? Key, Type? Exception) Import<T>(Func<byte[], T> import, byte[] subjectPublicKeyInfo) where T : class
		{
			try
			{
				return (import(subjectPublicKeyInfo), null);
			}
			catch (Exception e) when (e is ArgumentException or NotSupportedException or CryptographicException)
			{
				return (null, e.GetType());
			}
		}
	}

	// Certificates whose RSASSA-PSS-params have hash AlgorithmIdentifiers with NULL parameters and without parameters; RsaKey imports their keys with the same algorithms, and verifies them too.
	[Test]
	public async Task VerifiesCertificatesOfOpenSslAndTheBcl()
	{
		using RSA bclKey = CreateBclKey();
		List<(string Case, Certificate Certificate, SignatureAlgorithm[] KeyAlgorithms)> certificates =
		[
			("OpenSSL, RSASSA-PSS with SHA-256", Certificate.DecodePem(OpenSslCertificates.RsaPssSha256), Algorithms),
			("OpenSSL, RSASSA-PKCS1-v1_5 with SHA-384", Certificate.DecodePem(OpenSslCertificates.RsaPkcs1Sha384), Algorithms),
			("OpenSSL, id-RSASSA-PSS key with parameters", Certificate.DecodePem(OpenSslCertificates.RsassaPssKeySha512), [SignatureAlgorithm.RsaPssSha512]),
			("OpenSSL, id-RSASSA-PSS key without parameters", Certificate.DecodePem(OpenSslCertificates.RsassaPssKeyWithoutParametersSha384), PssAlgorithms),
		];

		foreach (SignatureAlgorithm algorithm in Algorithms)
		{
			using X509Certificate2 bcl = BclSelfSigned(bclKey, algorithm);
			certificates.Add(($"BCL, {algorithm}", Certificate.Decode(bcl.RawDataMemory.Span), Algorithms));
		}

		using (Assert.Multiple())
		{
			foreach ((string @case, Certificate certificate, SignatureAlgorithm[] keyAlgorithms) in certificates)
			{
				using PlatformRsaKey key = PlatformRsaKey.ImportSubjectPublicKeyInfo(certificate.PublicKeyInfo.Encoded.Span);
				using RsaKey rsaKey = RsaKey.ImportSubjectPublicKeyInfo(certificate.PublicKeyInfo.Encoded.Span);
				Certificate tampered = Tampered(certificate);

				await Assert.That(Algorithms.Where(key.Supports)).IsEquivalentTo(keyAlgorithms, CollectionOrdering.Matching).Because(@case);
				await Assert.That(Algorithms.Where(rsaKey.Supports)).IsEquivalentTo(keyAlgorithms, CollectionOrdering.Matching).Because(@case);
				await Assert.That(certificate.VerifySignature(key)).IsTrue().Because(@case);
				await Assert.That(certificate.VerifySignature(rsaKey)).IsTrue().Because(@case);
				await Assert.That(tampered.VerifySignature(key)).IsFalse().Because(@case);
				await Assert.That(tampered.VerifySignature(rsaKey)).IsFalse().Because(@case);
			}
		}
	}

	// The algorithm of a Wycheproof group's hash and its length, or 0 for a hash without one.
	private static (SignatureAlgorithm Algorithm, int HashLength) WycheproofAlgorithm(string? sha, bool pss)
	{
		return (sha, pss) switch
		{
			("SHA-256", false) => (SignatureAlgorithm.RsaPkcs1Sha256, 32),
			("SHA-384", false) => (SignatureAlgorithm.RsaPkcs1Sha384, 48),
			("SHA-512", false) => (SignatureAlgorithm.RsaPkcs1Sha512, 64),
			("SHA-256", true) => (SignatureAlgorithm.RsaPssSha256, 32),
			("SHA-384", true) => (SignatureAlgorithm.RsaPssSha384, 48),
			("SHA-512", true) => (SignatureAlgorithm.RsaPssSha512, 64),
			_ => (0, 0)
		};
	}

	// A platform key that signs with an RSA key of the BCL and calls OnSign during each signature, and records how many signatures overlap, as a key store or device that needs one signature at a time would see them.
	// It records too whether it is disposed during a signature.
	private sealed class ObservedRsa(RSAParameters parameters) : RSA
	{
		private readonly RSA _key = Create(parameters);
		private int _signing;
		private int _signatures;
		private int _maxConcurrentSignatures;
		private bool _disposedWhileSigning;
		private bool _isDisposed;

		public Action? OnSign { get; set; }

		public int Signatures => Volatile.Read(ref _signatures);

		public int MaxConcurrentSignatures => Volatile.Read(ref _maxConcurrentSignatures);

		public bool DisposedWhileSigning => Volatile.Read(ref _disposedWhileSigning);

		public bool IsDisposed => Volatile.Read(ref _isDisposed);

		// Waits until count signatures overlap or the timeout passes.
		public void WaitForSignatures(int count, TimeSpan timeout)
		{
			SpinWait.SpinUntil(() => Volatile.Read(ref _signing) >= count, timeout);
		}

		public override RSAParameters ExportParameters(bool includePrivateParameters)
		{
			return includePrivateParameters ? throw new CryptographicException("The key is not exportable.") : _key.ExportParameters(false);
		}

		public override void ImportParameters(RSAParameters parameters)
		{
			throw new NotSupportedException();
		}

		public override byte[] SignHash(byte[] hash, HashAlgorithmName hashAlgorithm, RSASignaturePadding padding)
		{
			int signing = Interlocked.Increment(ref _signing);
			Interlocked.Increment(ref _signatures);

			try
			{
				for (int max = Volatile.Read(ref _maxConcurrentSignatures); signing > max; max = Volatile.Read(ref _maxConcurrentSignatures))
				{
					Interlocked.CompareExchange(ref _maxConcurrentSignatures, signing, max);
				}

				OnSign?.Invoke();
				return _key.SignHash(hash, hashAlgorithm, padding);
			}
			finally
			{
				Interlocked.Decrement(ref _signing);
			}
		}

		public override bool VerifyHash(byte[] hash, byte[] signature, HashAlgorithmName hashAlgorithm, RSASignaturePadding padding)
		{
			throw new NotSupportedException();
		}

		protected override void Dispose(bool disposing)
		{
			if (disposing)
			{
				Volatile.Write(ref _disposedWhileSigning, Volatile.Read(ref _signing) > 0);
				Volatile.Write(ref _isDisposed, true);
				_key.Dispose();
			}

			base.Dispose(disposing);
		}
	}

	// A platform key whose signatures a test controls, as a device's may differ: one that refuses RSASSA-PSS or makes it with the largest salt, or one whose signatures are corrupt.
	// It counts the signatures that it is asked for.
	// Without a private exponent, it only reports its public key.
	private sealed class TestRsa(RSAParameters parameters, PssBehavior pss = PssBehavior.Sign, bool corrupt = false) : RSA
	{
		private readonly RSAParameters _parameters = parameters;
		private readonly RSA? _key = parameters.D is null ? null : Create(parameters);

		public int PssRequests { get; private set; }

		public int Pkcs1Requests { get; private set; }

		public bool IsDisposed { get; private set; }

		public override RSAParameters ExportParameters(bool includePrivateParameters)
		{
			return includePrivateParameters ? throw new CryptographicException("The key is not exportable.") : new RSAParameters { Modulus = _parameters.Modulus, Exponent = _parameters.Exponent };
		}

		public override void ImportParameters(RSAParameters parameters)
		{
			throw new NotSupportedException();
		}

		public override byte[] SignHash(byte[] hash, HashAlgorithmName hashAlgorithm, RSASignaturePadding padding)
		{
			RSA key = _key ?? throw new CryptographicException("The key has no private key.");
			byte[] signature;

			if (padding == RSASignaturePadding.Pss)
			{
				++PssRequests;
				int modulusBits = ModulusBits(_parameters);

				signature = pss switch
				{
					PssBehavior.Refuse => throw new CryptographicException("The device does not make RSASSA-PSS signatures."),
					PssBehavior.MaximumSalt => RawSign(_parameters, EncodePss(modulusBits, hashAlgorithm, hash, CreateDeterministicSource((modulusBits + 6) / 8 - hash.Length - 2))),
					_ => key.SignHash(hash, hashAlgorithm, padding)
				};
			}
			else
			{
				++Pkcs1Requests;
				signature = key.SignHash(hash, hashAlgorithm, padding);
			}

			if (corrupt)
			{
				signature[^1] ^= 1;
			}

			return signature;
		}

		public override bool VerifyHash(byte[] hash, byte[] signature, HashAlgorithmName hashAlgorithm, RSASignaturePadding padding)
		{
			throw new NotSupportedException();
		}

		protected override void Dispose(bool disposing)
		{
			if (disposing)
			{
				IsDisposed = true;
				_key?.Dispose();
			}

			base.Dispose(disposing);
		}
	}
}
