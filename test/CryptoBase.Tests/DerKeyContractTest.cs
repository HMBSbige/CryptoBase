using CryptoBase.Abstractions;
using CryptoBase.Kems.MLKem;
using CryptoBase.KeyAgreements.Ecdh;
using CryptoBase.KeyAgreements.Xdh;
using CryptoBase.Rsa;
using CryptoBase.Signatures.Ecdsa;
using CryptoBase.Signatures.EdDsa;
using CryptoBase.Signatures.MLDsa;
using CryptoBase.SM2;
using static CryptoBase.Tests.DerKeyTestUtils;
using static CryptoBase.Tests.KeyInfoTestUtils;
using static CryptoBase.Tests.TestUtils;

namespace CryptoBase.Tests;

// Checks every IDerKey against the behavior its documentation promises, for each private key form of the type.
// These are the only tests of the envelope rules of RFC 5958 and RFC 5280; each type's own tests check what privateKey and subjectPublicKey hold.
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
[GenerateGenericTest(typeof(EcdhP256))]
[GenerateGenericTest(typeof(EcdhP384))]
[GenerateGenericTest(typeof(EcdhP521))]
[GenerateGenericTest(typeof(EcdhSM2))]
[GenerateGenericTest(typeof(X25519))]
[GenerateGenericTest(typeof(X448))]
[GenerateGenericTest(typeof(MLKem512))]
[GenerateGenericTest(typeof(MLKem768))]
[GenerateGenericTest(typeof(MLKem1024))]
public class DerKeyContractTest<T> where T : class, IDerKey<T>
{
	[Test]
	public async Task EncodingsRoundTrip()
	{
		foreach (T key in KeysOfEachForm<T>())
		{
			byte[] subjectPublicKeyInfo = ExportSubjectPublicKeyInfo(key);
			byte[] pkcs8 = ExportPkcs8PrivateKey(key);

			using T fromPkcs8 = T.ImportPkcs8PrivateKey(pkcs8);
			using T fromSubjectPublicKeyInfo = T.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo);

			using (Assert.Multiple())
			{
				await Assert.That((key.HasPrivateKey, fromPkcs8.HasPrivateKey, fromSubjectPublicKeyInfo.HasPrivateKey)).IsEqualTo((true, true, false));
				await Assert.That(ExportPkcs8PrivateKey(fromPkcs8)).IsEquivalentTo(pkcs8, CollectionOrdering.Matching);
				await Assert.That(ExportSubjectPublicKeyInfo(fromPkcs8)).IsEquivalentTo(subjectPublicKeyInfo, CollectionOrdering.Matching);
				await Assert.That(ExportSubjectPublicKeyInfo(fromSubjectPublicKeyInfo)).IsEquivalentTo(subjectPublicKeyInfo, CollectionOrdering.Matching);
			}
		}
	}

	// The exception takes precedence over a short destination.
	[Test]
	public async Task PublicKeysAloneHaveNoPkcs8Encoding()
	{
		using T key = CreateKey<T>();
		using T publicKeyOnly = T.ImportSubjectPublicKeyInfo(ExportSubjectPublicKeyInfo(key));
		byte[] pkcs8 = CreateGuardedBuffer(0, key.Pkcs8PrivateKeyLength);

		using (Assert.Multiple())
		{
			await Assert.That(publicKeyOnly.HasPrivateKey).IsFalse();
			await Assert.That(() => publicKeyOnly.Pkcs8PrivateKeyLength).ThrowsExactly<InvalidOperationException>();
			await Assert.That(() => publicKeyOnly.ExportPkcs8PrivateKey(pkcs8)).ThrowsExactly<InvalidOperationException>();
			await Assert.That(() => publicKeyOnly.ExportPkcs8PrivateKey([])).ThrowsExactly<InvalidOperationException>();
			await Assert.That(pkcs8).All(static value => value is DestinationSentinel);
		}
	}

	[Test]
	public async Task ShortOutputsThrowAndStayUnchanged()
	{
		foreach (T key in KeysOfEachForm<T>())
		{
			using T publicKeyOnly = T.ImportSubjectPublicKeyInfo(ExportSubjectPublicKeyInfo(key));

			foreach (int shortfall in (int[])[1, int.MaxValue])
			{
				byte[] subjectPublicKeyInfo = ShortBuffer(key.SubjectPublicKeyInfoLength, shortfall);
				byte[] publicKeyOnlySubjectPublicKeyInfo = ShortBuffer(publicKeyOnly.SubjectPublicKeyInfoLength, shortfall);
				byte[] pkcs8 = ShortBuffer(key.Pkcs8PrivateKeyLength, shortfall);

				using (Assert.Multiple())
				{
					await Assert.That(() => key.ExportSubjectPublicKeyInfo(subjectPublicKeyInfo)).Throws<ArgumentException>().WithParameterName("destination");
					await Assert.That(() => publicKeyOnly.ExportSubjectPublicKeyInfo(publicKeyOnlySubjectPublicKeyInfo)).Throws<ArgumentException>().WithParameterName("destination");
					await Assert.That(() => key.ExportPkcs8PrivateKey(pkcs8)).Throws<ArgumentException>().WithParameterName("destination");

					await Assert.That(subjectPublicKeyInfo).All(static value => value is DestinationSentinel);
					await Assert.That(publicKeyOnlySubjectPublicKeyInfo).All(static value => value is DestinationSentinel);
					await Assert.That(pkcs8).All(static value => value is DestinationSentinel);
				}
			}
		}
	}

	[Test]
	public async Task LongerOutputsReceiveOnlyTheirLength()
	{
		foreach (T key in KeysOfEachForm<T>())
		{
			byte[] subjectPublicKeyInfo = ExportSubjectPublicKeyInfo(key);
			byte[] pkcs8 = ExportPkcs8PrivateKey(key);
			byte[] subjectPublicKeyInfoOutput = CreateGuardedBuffer(1, subjectPublicKeyInfo.Length);
			byte[] pkcs8Output = CreateGuardedBuffer(1, pkcs8.Length);

			int subjectPublicKeyInfoWritten = key.ExportSubjectPublicKeyInfo(subjectPublicKeyInfoOutput.AsSpan(1));
			int pkcs8Written = key.ExportPkcs8PrivateKey(pkcs8Output.AsSpan(1));

			using (Assert.Multiple())
			{
				await Assert.That((subjectPublicKeyInfoWritten, pkcs8Written)).IsEqualTo((key.SubjectPublicKeyInfoLength, key.Pkcs8PrivateKeyLength));
				await AssertOutput(subjectPublicKeyInfoOutput, 1, subjectPublicKeyInfo);
				await AssertOutput(pkcs8Output, 1, pkcs8);
			}
		}
	}

	[Test]
	public async Task MalformedEncodingsThrow()
	{
		using T key = CreateKey<T>();
		byte[] subjectPublicKeyInfo = ExportSubjectPublicKeyInfo(key);
		byte[] pkcs8 = ExportPkcs8PrivateKey(key);

		// A truncated encoding, one with a byte after it, one with another outer tag, nothing, and the other encoding.
		List<byte[]> otherPublicKeys = [Resize(subjectPublicKeyInfo, -1), Resize(subjectPublicKeyInfo, 1), [0x31, .. subjectPublicKeyInfo.AsSpan(1)], [], pkcs8];
		List<byte[]> otherPrivateKeys = [Resize(pkcs8, -1), Resize(pkcs8, 1), [0x31, .. pkcs8.AsSpan(1)], [], subjectPublicKeyInfo];

		foreach (IDerKey other in KeysOfOtherAlgorithms(key))
		{
			otherPublicKeys.Add(ExportSubjectPublicKeyInfo(other));
			otherPrivateKeys.Add(ExportPkcs8PrivateKey(other));
		}

		using (Assert.Multiple())
		{
			foreach (byte[] encoding in otherPublicKeys)
			{
				await Assert.That(() => T.ImportSubjectPublicKeyInfo(encoding)).Throws<ArgumentException>().WithParameterName("source");
			}

			foreach (byte[] encoding in otherPrivateKeys)
			{
				await Assert.That(() => T.ImportPkcs8PrivateKey(encoding)).Throws<ArgumentException>().WithParameterName("source");
			}
		}
	}

	[Test]
	public async Task Pkcs8EnvelopeVariantsImport()
	{
		byte[] attribute = Tlv(0xA0, Sequence(Oid("1.2.840.113549.1.9.9.20"), Tlv(0x31, Tlv(0x0C, "name"u8.ToArray()))));

		foreach (T key in KeysOfEachForm<T>())
		{
			(byte[] pkcs8, byte[] subjectPublicKeyInfo, byte[] algorithm, byte[] privateKey, byte[] publicKey) = PartsOf(key);

			(string Case, byte[] Encoding)[] cases =
			[
				("version 1", PrivateKeyInfo(0, algorithm, privateKey)),
				("version 1 with an attribute", PrivateKeyInfo(0, algorithm, privateKey, attribute)),
				("version 1 with an empty attribute set", PrivateKeyInfo(0, algorithm, privateKey, [0xA0, 0x00])),
				("version 1 with two sorted attributes", PrivateKeyInfo(0, algorithm, privateKey, [0xA0, 0x12, 0x30, 0x07, 0x06, 0x01, 0x2A, 0x31, 0x02, 0x05, 0x00, 0x30, 0x07, 0x06, 0x01, 0x2B, 0x31, 0x02, 0x05, 0x00])),
				("version 2 without the public key", PrivateKeyInfo(1, algorithm, privateKey)),
				("version 2 with the public key", PrivateKeyInfo(1, algorithm, privateKey, PublicKeyField(publicKey))),
				("version 2 with an attribute and the public key", PrivateKeyInfo(1, algorithm, privateKey, attribute, PublicKeyField(publicKey)))
			];

			using (Assert.Multiple())
			{
				foreach ((string @case, byte[] encoding) in cases)
				{
					using T imported = T.ImportPkcs8PrivateKey(encoding);
					await Assert.That(imported.HasPrivateKey).IsTrue().Because(@case);
					await Assert.That(ExportPkcs8PrivateKey(imported)).IsEquivalentTo(pkcs8, CollectionOrdering.Matching).Because(@case);
					await Assert.That(ExportSubjectPublicKeyInfo(imported)).IsEquivalentTo(subjectPublicKeyInfo, CollectionOrdering.Matching).Because(@case);
				}
			}
		}
	}

	[Test]
	public async Task MalformedEnvelopesThrow()
	{
		using (Assert.Multiple())
		{
			foreach (T key in KeysOfEachForm<T>())
			{
				(byte[] pkcs8, _, byte[] algorithm, byte[] privateKey, byte[] publicKey) = PartsOf(key);
				(string Case, byte[] Encoding)[] cases =
				[
					("a public key with one byte changed", PrivateKeyInfo(1, algorithm, privateKey, PublicKeyField(Flip(publicKey, publicKey.Length / 2)))),
					("a public key one byte short", PrivateKeyInfo(1, algorithm, privateKey, PublicKeyField(Resize(publicKey, -1)))),
					("a public key one byte long", PrivateKeyInfo(1, algorithm, privateKey, PublicKeyField(Resize(publicKey, 1)))),
					("an empty public key", PrivateKeyInfo(1, algorithm, privateKey, PublicKeyField([]))),
					("a public key in version 1", PrivateKeyInfo(0, algorithm, privateKey, PublicKeyField(publicKey))),
					("version 3, which RFC 5958 does not define", PrivateKeyInfo(2, algorithm, privateKey)),
					("a public key with unused bits", PrivateKeyInfo(1, algorithm, privateKey, Tlv(0x81, WithUnusedBit(publicKey)))),
					("a constructed public key", PrivateKeyInfo(1, algorithm, privateKey, Tlv(0xA1, Tlv(0x03, [0, .. publicKey])))),
					("the public key before the attributes", PrivateKeyInfo(1, algorithm, privateKey, PublicKeyField(publicKey), [0xA0, 0x00])),
					("truncated attributes", PrivateKeyInfo(0, algorithm, privateKey, [0xA0, 0x01, 0xFF])),
					("a truncated attribute", PrivateKeyInfo(0, algorithm, privateKey, [0xA0, 0x01, 0x30])),
					("an attribute without a type", PrivateKeyInfo(0, algorithm, privateKey, [0xA0, 0x02, 0x30, 0x00])),
					("an attribute without values", PrivateKeyInfo(0, algorithm, privateKey, [0xA0, 0x05, 0x30, 0x03, 0x06, 0x01, 0x2A])),
					("unsorted attributes", PrivateKeyInfo(0, algorithm, privateKey, [0xA0, 0x0E, 0x30, 0x05, 0x06, 0x01, 0x2B, 0x31, 0x00, 0x30, 0x05, 0x06, 0x01, 0x2A, 0x31, 0x00])),
					("a private key in a BIT STRING", Sequence([0x02, 0x01, 0x00], algorithm, Tlv(0x03, [0, .. privateKey]))),
					("NULL appended to the AlgorithmIdentifier", PrivateKeyInfo(0, WithNull(algorithm), privateKey)),
					("a redundant length byte", X509.X509TestUtils.WithRedundantLengthByte(pkcs8))
				];

				foreach ((string @case, byte[] encoding) in cases)
				{
					await Assert.That(() => T.ImportPkcs8PrivateKey(encoding)).Throws<ArgumentException>().WithParameterName("source").Because(@case);
				}
			}

			byte[] subjectPublicKeyInfo;

			using (T key = CreateKey<T>())
			{
				subjectPublicKeyInfo = ExportSubjectPublicKeyInfo(key);
			}

			(byte[] subjectAlgorithm, byte[] subjectPublicKey) = ReadSubjectPublicKeyInfo(subjectPublicKeyInfo);
			(string Case, byte[] Encoding)[] subjectPublicKeyInfoCases =
			[
				("NULL appended to the AlgorithmIdentifier", SubjectPublicKeyInfo(WithNull(subjectAlgorithm), subjectPublicKey)),
				("unused bits", Sequence(subjectAlgorithm, Tlv(0x03, WithUnusedBit(subjectPublicKey)))),
				("an OCTET STRING", Sequence(subjectAlgorithm, Tlv(0x04, subjectPublicKey))),
				("a constructed BIT STRING", Sequence(subjectAlgorithm, Tlv(0x23, Tlv(0x03, [0, .. subjectPublicKey])))),
				("a redundant length byte", X509.X509TestUtils.WithRedundantLengthByte(subjectPublicKeyInfo))
			];

			foreach ((string @case, byte[] encoding) in subjectPublicKeyInfoCases)
			{
				await Assert.That(() => T.ImportSubjectPublicKeyInfo(encoding)).Throws<ArgumentException>().WithParameterName("source").Because(@case);
			}
		}

		// The same AlgorithmIdentifier with a NULL after its contents.
		static byte[] WithNull(byte[] algorithmIdentifier)
		{
			return Sequence([.. X509.X509TestUtils.Contents(algorithmIdentifier), 0x05, 0x00]);
		}

		// The BIT STRING contents of key with one unused bit, which is 0.
		static byte[] WithUnusedBit(byte[] key)
		{
			return [1, .. key.AsSpan(0, key.Length - 1), (byte)(key[^1] & 0xFE)];
		}
	}

	// Disposal takes precedence over a missing private key.
	[Test]
	public async Task DisposedInstancesThrow()
	{
		T key = CreateKey<T>();
		T publicKeyOnly = T.ImportSubjectPublicKeyInfo(ExportSubjectPublicKeyInfo(key));
		byte[] subjectPublicKeyInfo = new byte[key.SubjectPublicKeyInfoLength];
		byte[] pkcs8 = new byte[key.Pkcs8PrivateKeyLength];
		key.Dispose();
		key.Dispose();
		publicKeyOnly.Dispose();

		using (Assert.Multiple())
		{
			foreach (T disposed in (T[])[key, publicKeyOnly])
			{
				await Assert.That(() => disposed.HasPrivateKey).ThrowsExactly<ObjectDisposedException>();
				await Assert.That(() => disposed.SubjectPublicKeyInfoLength).ThrowsExactly<ObjectDisposedException>();
				await Assert.That(() => disposed.Pkcs8PrivateKeyLength).ThrowsExactly<ObjectDisposedException>();
				await Assert.That(() => disposed.ExportSubjectPublicKeyInfo(subjectPublicKeyInfo)).ThrowsExactly<ObjectDisposedException>();
				await Assert.That(() => disposed.ExportPkcs8PrivateKey(pkcs8)).ThrowsExactly<ObjectDisposedException>();
			}
		}
	}

	// Imports and exports with every buffer ending at an inaccessible page.
	[Test]
	public async Task StaysWithinBuffers()
	{
		GuardPageBuffer.SkipUnlessSupported();

		foreach (T key in KeysOfEachForm<T>())
		{
			byte[] subjectPublicKeyInfo = ExportSubjectPublicKeyInfo(key);
			byte[] pkcs8 = ExportPkcs8PrivateKey(key);

			using GuardPageBuffer subjectPublicKeyInfoBuffer = new(subjectPublicKeyInfo.Length);
			using GuardPageBuffer pkcs8Buffer = new(pkcs8.Length);
			subjectPublicKeyInfo.CopyTo(subjectPublicKeyInfoBuffer.Span);
			pkcs8.CopyTo(pkcs8Buffer.Span);

			using T fromSubjectPublicKeyInfo = T.ImportSubjectPublicKeyInfo(subjectPublicKeyInfoBuffer.Span);
			using T fromPkcs8 = T.ImportPkcs8PrivateKey(pkcs8Buffer.Span);
			fromSubjectPublicKeyInfo.ExportSubjectPublicKeyInfo(subjectPublicKeyInfoBuffer.Span);
			fromPkcs8.ExportPkcs8PrivateKey(pkcs8Buffer.Span);

			using (Assert.Multiple())
			{
				await Assert.That(subjectPublicKeyInfoBuffer.Span.ToArray()).IsEquivalentTo(subjectPublicKeyInfo, CollectionOrdering.Matching);
				await Assert.That(pkcs8Buffer.Span.ToArray()).IsEquivalentTo(pkcs8, CollectionOrdering.Matching);
			}
		}
	}

	// The parts that the cases recombine.
	// RFC 5958's publicKey holds what the BIT STRING of the SubjectPublicKeyInfo holds for every type here, an RSAPublicKey and an ECPoint included.
	private static (byte[] Pkcs8, byte[] SubjectPublicKeyInfo, byte[] AlgorithmIdentifier, byte[] PrivateKey, byte[] PublicKey) PartsOf(T key)
	{
		byte[] pkcs8 = ExportPkcs8PrivateKey(key);
		byte[] subjectPublicKeyInfo = ExportSubjectPublicKeyInfo(key);
		(byte[] algorithmIdentifier, byte[] privateKey) = ReadPrivateKeyInfo(pkcs8);
		return (pkcs8, subjectPublicKeyInfo, algorithmIdentifier, privateKey, ReadSubjectPublicKeyInfo(subjectPublicKeyInfo).PublicKey);
	}
}
