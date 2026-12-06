using CryptoBase.Abstractions.Ciphers;
using CryptoBase.Ciphers.Aead;
using System.Security.Cryptography;

namespace CryptoBase.Tests.Ciphers.Aead;

public class ChaCha20Poly1305Test
{
	public static IEnumerable<(int Length, bool InPlace)> MessageCases()
	{
		int[] boundaries = [384, 448, 512, 576, 640, 704, 768, 832, 896, 960, 1024, 1088, 1216, 1280, 1536, 1984, 2048, 3072, 4096, 8192, 16384, 65536];
		int[] lengths = [.. Enumerable.Range(0, 301), .. boundaries.SelectMany(static boundary => new[] { boundary - 1, boundary, boundary + 1 }), 1031, 1500, 131073];
		int[] inPlaceLengths = [192, 193, 448, 449, 960, 961, 1024, 1025, 1500, 1984, 2047, 3072, 3073, 4096, 4097, 16384, 16385];

		foreach (int length in lengths.Order())
		{
			yield return (length, false);

			if (inPlaceLengths.Contains(length))
			{
				yield return (length, true);
			}
		}
	}

	// Poly1305 pads the associated data to whole blocks, but its length picks the Poly1305 backend together with the message length:
	// a long one moves short messages onto the widest backend, so these lengths cover each tail of its block groups.
	public static IEnumerable<int> AssociatedDataMessageLengths()
	{
		return [0, 1, 15, 16, 17, 31, 32, 33, 48, 63, 64, 65, 80, 96, 112, 127, 128, 129, 191, 192, 193, 255, 256, 257, 300];
	}

	[Test]
	[MethodDataSource(nameof(MessageCases))]
	public Task MatchesReferenceAtEveryLength(int length, bool inPlace)
	{
		return VerifyReference(13, length, inPlace);
	}

	[Test]
	[MatrixDataSource]
	public Task MatchesReferenceWithAssociatedData([Matrix(0, 4097)] int associatedDataLength, [MatrixMethod<ChaCha20Poly1305Test>(nameof(AssociatedDataMessageLengths))] int length)
	{
		return VerifyReference(associatedDataLength, length, false);
	}

	private static async Task VerifyReference(int associatedDataLength, int length, bool inPlace)
	{
		Skip.Unless(ChaCha20Poly1305.IsSupported, "The BCL ChaCha20-Poly1305 reference is not supported here.");

		byte[] key = TestUtils.CreateDeterministicSource(32);
		byte[] nonce = TestUtils.CreateDeterministicSource(ChaCha20Poly1305Cipher.NonceSize);
		byte[] associatedData = TestUtils.CreateDeterministicSource(associatedDataLength);
		using ChaCha20Poly1305 expected = new(key);
		using ChaCha20Poly1305Cipher crypto = new(key);

		byte[] plaintext = TestUtils.CreateDeterministicSource(length);
		byte[] expectedCiphertext = new byte[length];
		byte[] expectedTag = new byte[16];
		expected.Encrypt(nonce, plaintext, expectedCiphertext, expectedTag, associatedData);

		await VerifyEncryptAndDecrypt(crypto, nonce, plaintext, associatedData, inPlace, expectedCiphertext, expectedTag);
	}

	internal static async Task VerifyEncryptAndDecrypt<TCipher>(TCipher cipher, byte[] nonce, byte[] plaintext, byte[] associatedData, bool inPlace, byte[] expectedCiphertext, byte[] expectedTag) where TCipher : IAeadCipher<TCipher>
	{
		byte[] ciphertext = inPlace ? plaintext.ToArray() : new byte[plaintext.Length];
		byte[] tag = new byte[TCipher.TagSize];
		byte[] decrypted = inPlace ? ciphertext : new byte[plaintext.Length];
		cipher.Encrypt(nonce, inPlace ? ciphertext : plaintext, ciphertext, tag, associatedData);

		await Assert.That(ciphertext).IsEquivalentTo(expectedCiphertext, CollectionOrdering.Matching);
		await Assert.That(tag).IsEquivalentTo(expectedTag, CollectionOrdering.Matching);
		await Assert.That(cipher.TryDecrypt(nonce, ciphertext, tag, decrypted, associatedData)).IsTrue();
		await Assert.That(decrypted).IsEquivalentTo(plaintext, CollectionOrdering.Matching);
	}
}
