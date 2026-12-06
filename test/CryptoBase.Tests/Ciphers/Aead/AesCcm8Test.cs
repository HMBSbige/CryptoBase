using CryptoBase.Ciphers.Blocks.Aes;
using CryptoBase.Ciphers.Modes;
using CryptoBase.Ciphers.Modes.Ccm;
using static CryptoBase.Tests.TestUtils;

namespace CryptoBase.Tests.Ciphers.Aead;

// The tag length only changes the B0 flags and the truncation of the tag; AesCcmTest covers the key lengths and the associated data length encodings.
public class AesCcm8Test
{
	private const int TagLength = 8;

	[Test]
	[MethodDataSource(typeof(AesCcmTest), nameof(AesCcmTest.MessageLengths))]
	public Task MessagesMatchReference(int length)
	{
		return AssertMessage(length, 29);
	}

	[Test]
	[MatrixDataSource]
	public Task AssociatedDataMatchesReference([Matrix(0, 0xFF0A)] int associatedDataLength, [Matrix(0, 1, 16, 17, 32, 33, 4097)] int length)
	{
		return AssertMessage(length, associatedDataLength);
	}

	private static async Task AssertMessage(int length, int associatedDataLength)
	{
		byte[] key = CreateDeterministicSource(16);
		byte[] nonce = CreateDeterministicSource(Ccm8Mode<AesCipher>.NonceSize);
		byte[] associatedData = CreateDeterministicSource(associatedDataLength);
		byte[] plaintext = CreateDeterministicSource(length);
		(byte[] expected, byte[] expectedTag) = AesCcmTest.EncryptReference(key, nonce, plaintext, associatedData, TagLength);

		using (Ccm8Mode<AesCipher> cipher = Ccm8Mode<AesCipher>.Create(key))
		{
			await AeadTestUtils.AssertMessage(cipher, nonce, plaintext, associatedData, expected, expectedTag);
		}

		await AesCcmTest.AssertBuffered<CcmTag8>(key, nonce, plaintext, associatedData, expected, expectedTag);
	}
}
