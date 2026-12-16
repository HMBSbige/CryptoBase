using CryptoBase.Abstractions.KeyAgreements;
using CryptoBase.KeyAgreements.Ecdh;
using CryptoBase.KeyAgreements.Xdh;
using static CryptoBase.Tests.KeyAgreements.KeyAgreementTestUtils;
using static CryptoBase.Tests.TestUtils;

namespace CryptoBase.Tests.KeyAgreements;

// Checks every IKeyAgreement against the behavior its documentation promises; DerKeyContractTest checks the DER encodings alone.
[GenerateGenericTest(typeof(EcdhP256))]
[GenerateGenericTest(typeof(EcdhP384))]
[GenerateGenericTest(typeof(EcdhP521))]
[GenerateGenericTest(typeof(EcdhSM2))]
[GenerateGenericTest(typeof(X25519))]
[GenerateGenericTest(typeof(X448))]
public class KeyAgreementContractTest<T> where T : class, IKeyAgreement<T>
{
	[Test]
	public async Task PrivateKeysRoundTrip()
	{
		using T generated = T.GenerateKey();
		byte[] privateKey = ExportPrivateKey(generated);
		byte[] publicKey = ExportPublicKey(generated);

		using T imported = T.ImportPrivateKey(privateKey);
		using T fromPkcs8 = T.ImportPkcs8PrivateKey(ExportPkcs8PrivateKey(generated));

		using (Assert.Multiple())
		{
			await Assert.That(imported.HasPrivateKey).IsTrue();

			foreach (T key in (T[])[imported, fromPkcs8])
			{
				await Assert.That(ExportPrivateKey(key)).IsEquivalentTo(privateKey, CollectionOrdering.Matching);
				await Assert.That(ExportPublicKey(key)).IsEquivalentTo(publicKey, CollectionOrdering.Matching);
			}
		}
	}

	// An instance from the public key alone holds that key, which gives the same secrets.
	[Test]
	public async Task PublicKeysRoundTripWithoutThePrivateKey()
	{
		using T generated = T.GenerateKey();
		using T fromPrivateKey = T.ImportPrivateKey(ExportPrivateKey(generated));
		using T peer = T.GenerateKey();
		byte[] publicKey = ExportPublicKey(generated);
		byte[] subjectPublicKeyInfo = ExportSubjectPublicKeyInfo(generated);

		using T imported = T.ImportPublicKey(publicKey);
		using T fromSubjectPublicKeyInfo = T.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo);

		using (Assert.Multiple())
		{
			await Assert.That(fromPrivateKey.HasPrivateKey).IsTrue();
			await Assert.That(imported.HasPrivateKey).IsFalse();
			await Assert.That(ExportSubjectPublicKeyInfo(fromPrivateKey)).IsEquivalentTo(subjectPublicKeyInfo, CollectionOrdering.Matching);
			await Assert.That(ExportSubjectPublicKeyInfo(imported)).IsEquivalentTo(subjectPublicKeyInfo, CollectionOrdering.Matching);
			await Assert.That(subjectPublicKeyInfo.AsMemory(subjectPublicKeyInfo.Length - publicKey.Length)).IsEquivalentTo(publicKey, CollectionOrdering.Matching);

			foreach (T key in (T[])[imported, fromSubjectPublicKeyInfo])
			{
				await Assert.That(ExportPublicKey(key)).IsEquivalentTo(publicKey, CollectionOrdering.Matching);
				await Assert.That(DeriveSharedSecret(peer, ExportPublicKey(key))).IsEquivalentTo(DeriveSharedSecret(generated, ExportPublicKey(peer)), CollectionOrdering.Matching);
			}
		}
	}

	// The exception takes precedence over a false result and over a short destination, so every peer public key throws, the invalid ones included.
	[Test]
	public async Task InstancesWithoutThePrivateKeyCannotUseIt()
	{
		using T generated = T.GenerateKey();
		using T peer = T.GenerateKey();
		using T publicKeyOnly = T.ImportPublicKey(ExportPublicKey(generated));
		byte[] privateKey = CreateGuardedBuffer(0, T.PrivateKeyLength);
		byte[] sharedSecret = CreateGuardedBuffer(0, T.SharedSecretLength);

		using (Assert.Multiple())
		{
			await Assert.That(() => publicKeyOnly.ExportPrivateKey(privateKey)).ThrowsExactly<InvalidOperationException>();
			await Assert.That(() => publicKeyOnly.ExportPrivateKey([])).ThrowsExactly<InvalidOperationException>();

			foreach (byte[] input in PeerPublicKeys(ExportPublicKey(peer)))
			{
				await Assert.That(() => publicKeyOnly.TryDeriveSharedSecret(input, sharedSecret)).ThrowsExactly<InvalidOperationException>();
				await Assert.That(() => publicKeyOnly.TryDeriveSharedSecret(input, [])).ThrowsExactly<InvalidOperationException>();
			}

			await Assert.That(privateKey).All(static value => value is DestinationSentinel);
			await Assert.That(sharedSecret).All(static value => value is DestinationSentinel);
		}
	}

	[Test]
	public async Task BothPartiesDeriveTheSameSecret()
	{
		using T alice = T.GenerateKey();
		using T bob = T.GenerateKey();
		using T aliceCopy = T.ImportPrivateKey(ExportPrivateKey(alice));
		byte[] sharedSecret = DeriveSharedSecret(alice, ExportPublicKey(bob));

		using (Assert.Multiple())
		{
			await Assert.That(sharedSecret).Contains(static value => value is not DestinationSentinel);
			await Assert.That(DeriveSharedSecret(bob, ExportPublicKey(alice))).IsEquivalentTo(sharedSecret, CollectionOrdering.Matching);
			await Assert.That(DeriveSharedSecret(bob, ExportPublicKey(aliceCopy))).IsEquivalentTo(sharedSecret, CollectionOrdering.Matching);
			await Assert.That(DeriveSharedSecret(aliceCopy, ExportPublicKey(bob))).IsEquivalentTo(sharedSecret, CollectionOrdering.Matching);
			await Assert.That(DeriveSharedSecret(alice, ExportPublicKey(bob))).IsEquivalentTo(sharedSecret, CollectionOrdering.Matching);
		}
	}

	// The peer is a generated key, a public key alone or a SubjectPublicKeyInfo, or the instance itself.
	[Test]
	public async Task DeriveSharedSecretUsesThePeerInstance()
	{
		using T alice = T.GenerateKey();
		using T bob = T.GenerateKey();
		using T bobPublicKey = T.ImportPublicKey(ExportPublicKey(bob));
		using T bobSubjectPublicKeyInfo = T.ImportSubjectPublicKeyInfo(ExportSubjectPublicKeyInfo(bob));
		byte[] sharedSecret = DeriveSharedSecret(alice, ExportPublicKey(bob));
		byte[] output = CreateGuardedBuffer(1, T.SharedSecretLength);
		int written = alice.DeriveSharedSecret(bobPublicKey, output.AsSpan(1));

		using (Assert.Multiple())
		{
			foreach (T peer in (T[])[bob, bobPublicKey, bobSubjectPublicKeyInfo])
			{
				await Assert.That(DeriveSharedSecret(alice, peer)).IsEquivalentTo(sharedSecret, CollectionOrdering.Matching);
			}

			await Assert.That(DeriveSharedSecret(bob, alice)).IsEquivalentTo(sharedSecret, CollectionOrdering.Matching);
			await Assert.That(DeriveSharedSecret(alice, alice)).IsEquivalentTo(DeriveSharedSecret(alice, ExportPublicKey(alice)), CollectionOrdering.Matching);
			await Assert.That(written).IsEqualTo(T.SharedSecretLength);
			await AssertOutput(output, 1, sharedSecret);
		}
	}

	// Each check takes precedence over the later ones, which the short buffer and the instance without the private key would fail, and none writes to sharedSecret.
	[Test]
	public async Task DeriveSharedSecretThrows()
	{
		using T key = T.GenerateKey();
		using T peer = T.GenerateKey();
		using T publicKeyOnly = T.ImportPublicKey(ExportPublicKey(key));
		T disposed = T.GenerateKey();
		disposed.Dispose();
		byte[] sharedSecret = CreateGuardedBuffer(0, T.SharedSecretLength);
		byte[] shortSecret = ShortBuffer(T.SharedSecretLength, 1);

		using (Assert.Multiple())
		{
			await Assert.That(() => publicKeyOnly.DeriveSharedSecret(null!, shortSecret)).ThrowsExactly<ArgumentNullException>().WithParameterName("peer");
			await Assert.That(() => publicKeyOnly.DeriveSharedSecret(disposed, shortSecret)).ThrowsExactly<ObjectDisposedException>();
			await Assert.That(() => key.DeriveSharedSecret(peer, shortSecret)).Throws<ArgumentException>().WithParameterName("sharedSecret");
			await Assert.That(() => publicKeyOnly.DeriveSharedSecret(peer, sharedSecret)).ThrowsExactly<InvalidOperationException>();
			await Assert.That(() => publicKeyOnly.DeriveSharedSecret(peer, shortSecret)).ThrowsExactly<InvalidOperationException>();
			await Assert.That(() => disposed.DeriveSharedSecret(peer, sharedSecret)).ThrowsExactly<ObjectDisposedException>();
			await Assert.That(() => disposed.DeriveSharedSecret(null!, sharedSecret)).ThrowsExactly<ObjectDisposedException>();
			await Assert.That(sharedSecret).All(static value => value is DestinationSentinel);
			await Assert.That(shortSecret).All(static value => value is DestinationSentinel);
		}
	}

	[Test]
	public async Task UnrelatedKeysGiveOtherSecrets()
	{
		using T alice = T.GenerateKey();
		using T bob = T.GenerateKey();
		using T carol = T.GenerateKey();
		byte[] sharedSecret = DeriveSharedSecret(alice, ExportPublicKey(bob));

		using (Assert.Multiple())
		{
			await Assert.That(DeriveSharedSecret(alice, ExportPublicKey(carol))).IsNotEquivalentTo(sharedSecret, CollectionOrdering.Matching);
			await Assert.That(DeriveSharedSecret(carol, ExportPublicKey(bob))).IsNotEquivalentTo(sharedSecret, CollectionOrdering.Matching);
		}
	}

	[Test]
	public async Task GenerateKeyIsRandomized()
	{
		using T first = T.GenerateKey();
		using T second = T.GenerateKey();

		using (Assert.Multiple())
		{
			await Assert.That(ExportPrivateKey(first)).IsNotEquivalentTo(ExportPrivateKey(second), CollectionOrdering.Matching);
			await Assert.That(ExportPublicKey(first)).IsNotEquivalentTo(ExportPublicKey(second), CollectionOrdering.Matching);
		}
	}

	[Test]
	public async Task PublicKeysOfTheWrongLengthReturnFalse()
	{
		using T key = T.GenerateKey();
		using T peer = T.GenerateKey();
		byte[] publicKey = ExportPublicKey(peer);

		using (Assert.Multiple())
		{
			foreach (byte[] input in (byte[][])[[], Resize(publicKey, -1), Resize(publicKey, 1), [.. publicKey, .. publicKey]])
			{
				(bool result, byte[] output) = TryDeriveSharedSecret(key, input);
				await Assert.That(result).IsFalse().Because($"{input.Length} bytes");
				await Assert.That(output).All(static value => value is DestinationSentinel);
			}
		}
	}

	[Test]
	public async Task InvalidPublicKeysReturnFalse()
	{
		using T first = T.GenerateKey();
		using T second = T.GenerateKey();
		T[] keys = [first, second];
		byte[][] invalidPublicKeys = KeyAgreementChecks.Of<T>().InvalidPublicKeys;

		using (Assert.Multiple())
		{
			for (int i = 0; i < invalidPublicKeys.Length; ++i)
			{
				byte[] invalid = invalidPublicKeys[i];
				string reason = $"invalid public key {i}";
				await Assert.That(invalid.Length).IsEqualTo(T.PublicKeyLength).Because(reason);

				foreach (T key in keys)
				{
					(bool result, byte[] output) = TryDeriveSharedSecret(key, invalid);
					await Assert.That(result).IsFalse().Because(reason);
					await Assert.That(output).All(static value => value is DestinationSentinel).Because(reason);
				}
			}
		}
	}

	// The public keys that every derivation rejects do not import, alone or in a SubjectPublicKeyInfo, which ends with the public key.
	[Test]
	public async Task InvalidPublicKeysThrowOnImport()
	{
		byte[][] invalidPublicKeys = KeyAgreementChecks.Of<T>().InvalidPublicKeys;
		using T key = T.GenerateKey();
		byte[] subjectPublicKeyInfo = ExportSubjectPublicKeyInfo(key);
		byte[] prefix = subjectPublicKeyInfo.AsSpan(0, subjectPublicKeyInfo.Length - T.PublicKeyLength).ToArray();

		using (Assert.Multiple())
		{
			for (int i = 0; i < invalidPublicKeys.Length; ++i)
			{
				byte[] invalid = invalidPublicKeys[i];
				string reason = $"invalid public key {i}";
				await Assert.That(invalid.Length).IsEqualTo(T.PublicKeyLength).Because(reason);
				await Assert.That(() => T.ImportPublicKey(invalid)).Throws<ArgumentException>().WithParameterName("source").Because(reason);
				await Assert.That(() => T.ImportSubjectPublicKeyInfo([.. prefix, .. invalid])).Throws<ArgumentException>().WithParameterName("source").Because(reason);
			}
		}
	}

	[Test]
	public async Task InvalidPrivateKeysThrow()
	{
		byte[][] invalidPrivateKeys = KeyAgreementChecks.Of<T>().InvalidPrivateKeys;

		using (Assert.Multiple())
		{
			for (int i = 0; i < invalidPrivateKeys.Length; ++i)
			{
				byte[] invalid = invalidPrivateKeys[i];
				string reason = $"invalid private key {i}";
				await Assert.That(invalid.Length).IsEqualTo(T.PrivateKeyLength).Because(reason);
				await Assert.That(() => T.ImportPrivateKey(invalid)).Throws<ArgumentException>().WithParameterName("source").Because(reason);
			}
		}
	}

	[Test]
	public async Task ImportsOfTheWrongLengthThrow()
	{
		using T key = T.GenerateKey();
		byte[] privateKey = ExportPrivateKey(key);
		byte[] publicKey = ExportPublicKey(key);

		using (Assert.Multiple())
		{
			foreach (byte[] input in (byte[][])[[], Resize(privateKey, -1), Resize(privateKey, 1)])
			{
				await Assert.That(() => T.ImportPrivateKey(input)).Throws<ArgumentException>().WithParameterName("source").Because($"{input.Length} bytes");
			}

			foreach (byte[] input in (byte[][])[[], Resize(publicKey, -1), Resize(publicKey, 1)])
			{
				await Assert.That(() => T.ImportPublicKey(input)).Throws<ArgumentException>().WithParameterName("source").Because($"{input.Length} bytes");
			}

			// A raw key is not its DER encoding.
			await Assert.That(() => T.ImportSubjectPublicKeyInfo(publicKey)).Throws<ArgumentException>().WithParameterName("source");
			await Assert.That(() => T.ImportPkcs8PrivateKey(privateKey)).Throws<ArgumentException>().WithParameterName("source");
		}
	}

	[Test]
	public async Task ShortOutputsThrowAndStayUnchanged()
	{
		using T key = T.GenerateKey();
		using T peer = T.GenerateKey();
		byte[][] peerPublicKeys = PeerPublicKeys(ExportPublicKey(peer));

		foreach (int shortfall in (int[])[1, int.MaxValue])
		{
			byte[] privateKey = ShortBuffer(T.PrivateKeyLength, shortfall);
			byte[] publicKey = ShortBuffer(T.PublicKeyLength, shortfall);
			byte[] sharedSecret = ShortBuffer(T.SharedSecretLength, shortfall);

			using (Assert.Multiple())
			{
				await Assert.That(() => key.ExportPrivateKey(privateKey)).Throws<ArgumentException>().WithParameterName("destination");
				await Assert.That(() => key.ExportPublicKey(publicKey)).Throws<ArgumentException>().WithParameterName("destination");

				foreach (byte[] input in peerPublicKeys)
				{
					await Assert.That(() => key.TryDeriveSharedSecret(input, sharedSecret)).Throws<ArgumentException>().WithParameterName("sharedSecret");
				}

				foreach (byte[] buffer in (byte[][])[privateKey, publicKey, sharedSecret])
				{
					await Assert.That(buffer).All(static value => value is DestinationSentinel);
				}
			}
		}
	}

	[Test]
	public async Task LongerOutputsReceiveOnlyTheirLength()
	{
		using T key = T.GenerateKey();
		using T peer = T.GenerateKey();
		byte[] privateKey = ExportPrivateKey(key);
		byte[] publicKey = ExportPublicKey(key);
		byte[] peerPublicKey = ExportPublicKey(peer);
		byte[] sharedSecret = DeriveSharedSecret(peer, publicKey);

		byte[] privateKeyOutput = CreateGuardedBuffer(1, privateKey.Length);
		byte[] publicKeyOutput = CreateGuardedBuffer(1, publicKey.Length);
		byte[] sharedSecretOutput = CreateGuardedBuffer(1, sharedSecret.Length);

		int privateKeyWritten = key.ExportPrivateKey(privateKeyOutput.AsSpan(1));
		int publicKeyWritten = key.ExportPublicKey(publicKeyOutput.AsSpan(1));
		bool derivationResult = key.TryDeriveSharedSecret(peerPublicKey, sharedSecretOutput.AsSpan(1));

		using (Assert.Multiple())
		{
			await Assert.That((privateKeyWritten, publicKeyWritten)).IsEqualTo((T.PrivateKeyLength, T.PublicKeyLength));
			await Assert.That(sharedSecret.Length).IsEqualTo(T.SharedSecretLength);
			await Assert.That(derivationResult).IsTrue();
			await AssertOutput(privateKeyOutput, 1, privateKey);
			await AssertOutput(publicKeyOutput, 1, publicKey);
			await AssertOutput(sharedSecretOutput, 1, sharedSecret);
		}
	}

	[Test]
	public async Task DerivationMayOverlapItsInput()
	{
		using T key = T.GenerateKey();
		using T peer = T.GenerateKey();
		byte[] peerPublicKey = ExportPublicKey(peer);
		byte[] sharedSecret = DeriveSharedSecret(key, peerPublicKey);
		int publicKeyLength = T.PublicKeyLength;
		int secretLength = T.SharedSecretLength;

		using (Assert.Multiple())
		{
			foreach ((int keyOffset, int secretOffset) in ((int, int)[])[(0, 0), (0, 1), (0, publicKeyLength - secretLength), (0, publicKeyLength - 1), (1, 0), (secretLength - 1, 0)])
			{
				byte[] buffer = new byte[publicKeyLength + secretLength];
				peerPublicKey.CopyTo(buffer, keyOffset);
				bool result = key.TryDeriveSharedSecret(buffer.AsSpan(keyOffset, publicKeyLength), buffer.AsSpan(secretOffset, secretLength));
				await Assert.That(result).IsTrue().Because($"key at {keyOffset}, secret at {secretOffset}");
				await Assert.That(buffer.AsMemory(secretOffset, secretLength)).IsEquivalentTo(sharedSecret, CollectionOrdering.Matching).Because($"key at {keyOffset}, secret at {secretOffset}");
			}
		}
	}

	[Test]
	public async Task DisposedInstancesThrow()
	{
		T key = T.GenerateKey();
		using T peer = T.GenerateKey();
		byte[][] peerPublicKeys = PeerPublicKeys(ExportPublicKey(peer));
		key.Dispose();
		key.Dispose();

		using (Assert.Multiple())
		{
			await Assert.That(() => key.HasPrivateKey).ThrowsExactly<ObjectDisposedException>();
			await Assert.That(() => key.ExportPrivateKey(new byte[T.PrivateKeyLength])).ThrowsExactly<ObjectDisposedException>();
			await Assert.That(() => key.ExportPublicKey(new byte[T.PublicKeyLength])).ThrowsExactly<ObjectDisposedException>();
			await Assert.That(() => key.TryDeriveSharedSecret(peerPublicKeys[0], [])).ThrowsExactly<ObjectDisposedException>();

			foreach (byte[] input in peerPublicKeys)
			{
				await Assert.That(() => key.TryDeriveSharedSecret(input, new byte[T.SharedSecretLength])).ThrowsExactly<ObjectDisposedException>();
			}
		}
	}

	[Test]
	public async Task StaysWithinBuffers()
	{
		GuardPageBuffer.SkipUnlessSupported();

		using T generated = T.GenerateKey();
		using T peer = T.GenerateKey();
		byte[] privateKey = ExportPrivateKey(generated);
		byte[] publicKey = ExportPublicKey(generated);
		byte[] sharedSecret = DeriveSharedSecret(peer, publicKey);

		using GuardPageBuffer privateKeyBuffer = new(privateKey.Length);
		using GuardPageBuffer publicKeyBuffer = new(publicKey.Length);
		using GuardPageBuffer peerPublicKeyBuffer = new(T.PublicKeyLength);
		using GuardPageBuffer sharedSecretBuffer = new(T.SharedSecretLength);
		privateKey.CopyTo(privateKeyBuffer.Span);
		peer.ExportPublicKey(peerPublicKeyBuffer.Span);

		using T imported = T.ImportPrivateKey(privateKeyBuffer.Span);
		using T importedPeer = T.ImportPublicKey(peerPublicKeyBuffer.Span);
		imported.ExportPrivateKey(privateKeyBuffer.Span);
		imported.ExportPublicKey(publicKeyBuffer.Span);
		importedPeer.ExportPublicKey(peerPublicKeyBuffer.Span);
		bool derivationResult = imported.TryDeriveSharedSecret(peerPublicKeyBuffer.Span, sharedSecretBuffer.Span);

		using (Assert.Multiple())
		{
			await Assert.That(derivationResult).IsTrue();
			await Assert.That(sharedSecretBuffer.Span.ToArray()).IsEquivalentTo(sharedSecret, CollectionOrdering.Matching);
			await Assert.That(privateKeyBuffer.Span.ToArray()).IsEquivalentTo(privateKey, CollectionOrdering.Matching);
			await Assert.That(publicKeyBuffer.Span.ToArray()).IsEquivalentTo(publicKey, CollectionOrdering.Matching);
		}
	}

	// The all-zero public key is invalid for every type: no point for ECDH, and of small order for XDH.
	[Test]
	public async Task KeyOperationsDoNotAllocate()
	{
		// Without optimization, every read of a constant ReadOnlySpan<ulong>, such as a field constant, allocates a field handle.
		SkipUnlessOptimized<T>();

		using T key = T.GenerateKey();
		using T peer = T.GenerateKey();
		byte[] privateKey = new byte[T.PrivateKeyLength];
		byte[] publicKey = new byte[T.PublicKeyLength];
		byte[] peerPublicKey = ExportPublicKey(peer);
		byte[] invalidPublicKey = new byte[T.PublicKeyLength];
		byte[] sharedSecret = new byte[T.SharedSecretLength];

		bool results = Exercise(key, privateKey, publicKey, peerPublicKey, invalidPublicKey, sharedSecret);
		long before = GC.GetAllocatedBytesForCurrentThread();
		results &= Exercise(key, privateKey, publicKey, peerPublicKey, invalidPublicKey, sharedSecret);
		long allocated = GC.GetAllocatedBytesForCurrentThread() - before;

		using (Assert.Multiple())
		{
			await Assert.That(allocated).IsZero();
			await Assert.That(results).IsTrue();
			await Assert.That(sharedSecret).IsEquivalentTo(DeriveSharedSecret(peer, publicKey), CollectionOrdering.Matching);
		}
	}

	private static bool Exercise(T key, byte[] privateKey, byte[] publicKey, byte[] peerPublicKey, byte[] invalidPublicKey, byte[] sharedSecret)
	{
		key.ExportPrivateKey(privateKey);
		key.ExportPublicKey(publicKey);
		bool rejected = !key.TryDeriveSharedSecret(invalidPublicKey, sharedSecret);
		return key.TryDeriveSharedSecret(peerPublicKey, sharedSecret) & rejected;
	}

	private static byte[][] PeerPublicKeys(byte[] valid)
	{
		return [valid, [], Resize(valid, -1), Resize(valid, 1), .. KeyAgreementChecks.Of<T>().InvalidPublicKeys];
	}
}
