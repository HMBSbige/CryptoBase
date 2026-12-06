using CryptoBase.Ciphers.Aead;
using CryptoBase.Ciphers.Streams;
using CryptoBase.Macs.Poly1305;
using System.Buffers.Binary;

namespace CryptoBase.Tests.Ciphers.Aead;

public class XChaCha20Poly1305Test
{
	[Test]
	[MethodDataSource(typeof(ChaCha20Poly1305Test), nameof(ChaCha20Poly1305Test.MessageCases))]
	public Task MatchesConstructionAtEveryLength(int length, bool inPlace)
	{
		return VerifyConstruction(13, length, inPlace);
	}

	[Test]
	[MatrixDataSource]
	public Task MatchesConstructionWithAssociatedData([Matrix(0, 4097)] int associatedDataLength, [MatrixMethod<ChaCha20Poly1305Test>(nameof(ChaCha20Poly1305Test.AssociatedDataMessageLengths))] int length)
	{
		return VerifyConstruction(associatedDataLength, length, false);
	}

	private static async Task VerifyConstruction(int associatedDataLength, int length, bool inPlace)
	{
		byte[] key = TestUtils.CreateDeterministicSource(XChaCha20Poly1305Cipher.KeySize);
		byte[] nonce = TestUtils.CreateDeterministicSource(XChaCha20Poly1305Cipher.NonceSize);
		byte[] associatedData = TestUtils.CreateDeterministicSource(associatedDataLength);
		using XChaCha20Poly1305Cipher crypto = new(key);

		byte[] plaintext = TestUtils.CreateDeterministicSource(length);
		byte[] keyStream = new byte[64 + length];

		using (XChaCha20Cipher stream = new(key, nonce))
		{
			stream.Xor(keyStream, keyStream);
		}

		byte[] expectedCiphertext = new byte[length];

		for (int i = 0; i < length; ++i)
		{
			expectedCiphertext[i] = (byte)(plaintext[i] ^ keyStream[64 + i]);
		}

		int paddedAssociatedDataLength = associatedDataLength + 15 & ~15;
		byte[] macInput = new byte[paddedAssociatedDataLength + (length + 15 & ~15) + 16];
		associatedData.CopyTo(macInput, 0);
		expectedCiphertext.CopyTo(macInput, paddedAssociatedDataLength);
		BinaryPrimitives.WriteUInt64LittleEndian(macInput.AsSpan(macInput.Length - 16), (ulong)associatedDataLength);
		BinaryPrimitives.WriteUInt64LittleEndian(macInput.AsSpan(macInput.Length - 8), (ulong)length);
		byte[] expectedTag = new byte[XChaCha20Poly1305Cipher.TagSize];
		Poly1305Algorithm.Mac(keyStream.AsSpan(0, Poly1305Algorithm.KeyLengthInBytes), macInput, expectedTag);

		await ChaCha20Poly1305Test.VerifyEncryptAndDecrypt(crypto, nonce, plaintext, associatedData, inPlace, expectedCiphertext, expectedTag);
	}
}
