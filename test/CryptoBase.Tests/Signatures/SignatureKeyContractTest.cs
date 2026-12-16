using CryptoBase.Abstractions.Signatures;
using CryptoBase.Rsa;
using CryptoBase.Signatures.Ecdsa;
using CryptoBase.Signatures.EdDsa;
using CryptoBase.Signatures.MLDsa;
using CryptoBase.SM2;
using static CryptoBase.Tests.Signatures.SignatureTestUtils;
using static CryptoBase.Tests.TestUtils;

namespace CryptoBase.Tests.Signatures;

// Checks every ISignatureKey against the behavior its documentation promises; DerKeyContractTest checks the DER encodings and HasPrivateKey, and the known-answer and differential tests check the values.
[GenerateGenericTest(typeof(MLDsa44))]
[GenerateGenericTest(typeof(MLDsa65))]
[GenerateGenericTest(typeof(MLDsa87))]
[GenerateGenericTest(typeof(EcdsaP256))]
[GenerateGenericTest(typeof(EcdsaP384))]
[GenerateGenericTest(typeof(EcdsaP521))]
[GenerateGenericTest(typeof(Ed25519))]
[GenerateGenericTest(typeof(Ed448))]
[GenerateGenericTest(typeof(RsaKey))]
[GenerateGenericTest(typeof(SM2Key))]
public class SignatureKeyContractTest<T> where T : class, ISignatureKey<T>
{
	// Every instance verifies what every instance with the private key signs, whichever encoding it was imported from.
	// A deterministic algorithm signs alike with the generated key and the imported one.
	[Test]
	public async Task ImportedKeysSignAndVerifyAlike()
	{
		using T generated = GenerateKey<T>();
		using T fromPrivateKey = T.ImportPkcs8PrivateKey(ExportPkcs8PrivateKey(generated));
		using T fromSubjectPublicKeyInfo = T.ImportSubjectPublicKeyInfo(ExportSubjectPublicKeyInfo(generated));
		byte[] message = CreateDeterministicSource(100);

		foreach (SignatureAlgorithm algorithm in AlgorithmsOf<T>())
		{
			byte[] generatedSignature = Sign(generated, algorithm, message);
			byte[] importedSignature = Sign(fromPrivateKey, algorithm, message);

			using (Assert.Multiple())
			{
				foreach (byte[] signature in (byte[][])[generatedSignature, importedSignature])
				{
					foreach (T verifier in (T[])[generated, fromPrivateKey, fromSubjectPublicKeyInfo])
					{
						await Assert.That(verifier.Verify(algorithm, message, signature)).IsTrue();
					}
				}

				if (IsDeterministic<T>(algorithm))
				{
					await Assert.That(importedSignature).IsEquivalentTo(generatedSignature, CollectionOrdering.Matching);
				}
			}
		}
	}

	[Test]
	public async Task MissingPrivateKeyThrowsInvalidOperation()
	{
		using T generated = GenerateKey<T>();
		using T publicOnly = T.ImportSubjectPublicKeyInfo(ExportSubjectPublicKeyInfo(generated));

		using (Assert.Multiple())
		{
			foreach (SignatureAlgorithm algorithm in AlgorithmsOf<T>())
			{
				byte[] signature = CreateGuardedBuffer(0, publicOnly.GetMaxSignatureLength(algorithm));
				await Assert.That(() => publicOnly.Sign(algorithm, [1, 2, 3], signature)).ThrowsExactly<InvalidOperationException>();
				await Assert.That(signature).All(static value => value is DestinationSentinel);
			}
		}
	}

	[Test]
	[Arguments(1)]
	[Arguments(int.MaxValue)]
	public async Task ShortOutputsThrowAndStayUnchanged(int shortfall)
	{
		using T key = GenerateKey<T>();

		using (Assert.Multiple())
		{
			foreach (SignatureAlgorithm algorithm in AlgorithmsOf<T>())
			{
				byte[] signature = ShortBuffer(key.GetMaxSignatureLength(algorithm), shortfall);
				await Assert.That(() => key.Sign(algorithm, [1, 2, 3], signature)).Throws<ArgumentException>().WithParameterName("destination").Because(algorithm.ToString());
				await Assert.That(signature).All(static value => value is DestinationSentinel).Because(algorithm.ToString());
			}
		}
	}

	[Test]
	public async Task LongerOutputsReceiveOnlyTheirLength()
	{
		using T key = GenerateKey<T>();

		using (Assert.Multiple())
		{
			foreach (SignatureAlgorithm algorithm in AlgorithmsOf<T>())
			{
				byte[] message = CreateDeterministicSource(10);
				byte[] signatureOutput = CreateGuardedBuffer(1, key.GetMaxSignatureLength(algorithm));
				int signatureWritten = key.Sign(algorithm, message, signatureOutput.AsSpan(1));
				byte[] signature = signatureOutput.AsSpan(1, signatureWritten).ToArray();

				await Assert.That(signatureWritten).IsBetween(1, key.GetMaxSignatureLength(algorithm));
				await AssertOutput(signatureOutput, 1, signature);
				await Assert.That(key.Verify(algorithm, message, signature)).IsTrue();
			}
		}
	}

	[Test]
	public async Task SupportsOnlyItsAlgorithms()
	{
		using T key = GenerateKey<T>();
		SignatureAlgorithm[] supported = AlgorithmsOf<T>();
		byte[] message = CreateDeterministicSource(10);
		byte[] signature = Sign(key, supported[0], message);
		byte[] destination = CreateGuardedBuffer(0, signature.Length);

		using (Assert.Multiple())
		{
			foreach (SignatureAlgorithm algorithm in (SignatureAlgorithm[])[.. Enum.GetValues<SignatureAlgorithm>(), 0, (SignatureAlgorithm)(-1), (SignatureAlgorithm)int.MaxValue])
			{
				if (supported.Contains(algorithm))
				{
					await Assert.That(key.Supports(algorithm)).IsTrue().Because(algorithm.ToString());
					continue;
				}

				await Assert.That(key.Supports(algorithm)).IsFalse().Because(algorithm.ToString());
				await Assert.That(() => key.GetMaxSignatureLength(algorithm)).Throws<ArgumentException>().WithParameterName("algorithm");
				await Assert.That(() => key.Sign(algorithm, message, destination)).Throws<ArgumentException>().WithParameterName("algorithm");
				await Assert.That(() => key.Verify(algorithm, message, signature)).Throws<ArgumentException>().WithParameterName("algorithm");
			}

			await Assert.That(destination).All(static value => value is DestinationSentinel);
		}
	}

	[Test]
	public async Task TamperedSignaturesFailVerification()
	{
		using T key = GenerateKey<T>();
		byte[] message = CreateDeterministicSource(40);

		foreach (SignatureAlgorithm algorithm in AlgorithmsOf<T>())
		{
			byte[] signature = Sign(key, algorithm, message);

			using (Assert.Multiple())
			{
				foreach ((int index, byte[] tampered) in Tampered(signature).Index())
				{
					await Assert.That(key.Verify(algorithm, message, tampered)).IsFalse().Because($"{algorithm}, tampered signature {index}");
				}

				await Assert.That(key.Verify(algorithm, message, signature)).IsTrue();
				await Assert.That(key.Verify(algorithm, Flip(message, 0), signature)).IsFalse();
				await Assert.That(key.Verify(algorithm, message, Resize(signature, -1))).IsFalse();
				await Assert.That(key.Verify(algorithm, message, Resize(signature, 1))).IsFalse();
				await Assert.That(key.Verify(algorithm, message, [])).IsFalse();
				await Assert.That(key.Verify(algorithm, message, new byte[signature.Length])).IsFalse();
			}
		}
	}

	// GenerateKey always draws randomness, and Sign does unless the algorithm is deterministic.
	[Test]
	public async Task GenerateKeyAndRandomizedSigningDrawRandomness()
	{
		using T first = GenerateNewKey<T>();
		using T second = GenerateNewKey<T>();
		byte[] message = CreateDeterministicSource(20);

		using (Assert.Multiple())
		{
			await Assert.That(ExportPkcs8PrivateKey(first)).IsNotEquivalentTo(ExportPkcs8PrivateKey(second), CollectionOrdering.Matching);

			foreach (SignatureAlgorithm algorithm in AlgorithmsOf<T>())
			{
				byte[] firstSignature = Sign(first, algorithm, message);
				byte[] secondSignature = Sign(first, algorithm, message);

				if (IsDeterministic<T>(algorithm))
				{
					await Assert.That(secondSignature).IsEquivalentTo(firstSignature, CollectionOrdering.Matching);
				}
				else
				{
					await Assert.That(firstSignature).IsNotEquivalentTo(secondSignature, CollectionOrdering.Matching);
				}

				await Assert.That(first.Verify(algorithm, message, firstSignature)).IsTrue();
				await Assert.That(first.Verify(algorithm, message, secondSignature)).IsTrue();
			}
		}
	}

	[Test]
	public async Task DisposedInstancesThrow()
	{
		T key = GenerateKey<T>();
		SignatureAlgorithm algorithm = AlgorithmsOf<T>()[0];
		byte[] message = CreateDeterministicSource(10);
		byte[] signature = Sign(key, algorithm, message);
		key.Dispose();
		key.Dispose();

		using (Assert.Multiple())
		{
			await Assert.That(() => key.HasPrivateKey).ThrowsExactly<ObjectDisposedException>();
			await Assert.That(() => key.Supports(algorithm)).ThrowsExactly<ObjectDisposedException>();
			await Assert.That(() => key.GetMaxSignatureLength(algorithm)).ThrowsExactly<ObjectDisposedException>();
			await Assert.That(() => key.Sign(algorithm, message, new byte[signature.Length])).ThrowsExactly<ObjectDisposedException>();
			await Assert.That(() => key.Verify(algorithm, message, signature)).ThrowsExactly<ObjectDisposedException>();
		}
	}

	// Signing and verification with every buffer ending at an inaccessible page.
	// A signature may be shorter than the maximum, so it is verified from a buffer of its own length.
	[Test]
	public async Task StaysWithinBuffers()
	{
		GuardPageBuffer.SkipUnlessSupported();

		using T generated = GenerateKey<T>();
		using T fromSubjectPublicKeyInfo = T.ImportSubjectPublicKeyInfo(ExportSubjectPublicKeyInfo(generated));
		SignatureAlgorithm algorithm = AlgorithmsOf<T>()[0];
		byte[] message = CreateDeterministicSource(33);

		using GuardPageBuffer messageBuffer = new(message.Length);
		using GuardPageBuffer signatureBuffer = new(generated.GetMaxSignatureLength(algorithm));
		message.CopyTo(messageBuffer.Span);

		int written = generated.Sign(algorithm, messageBuffer.Span, signatureBuffer.Span);
		using GuardPageBuffer writtenSignatureBuffer = new(written);
		signatureBuffer.Span.Slice(0, written).CopyTo(writtenSignatureBuffer.Span);
		bool verified = fromSubjectPublicKeyInfo.Verify(algorithm, messageBuffer.Span, writtenSignatureBuffer.Span);

		using (Assert.Multiple())
		{
			await Assert.That(written).IsBetween(1, signatureBuffer.Span.Length);
			await Assert.That(verified).IsTrue();
		}
	}
}
