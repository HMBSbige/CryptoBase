using CryptoBase.Ciphers.Blocks.Aes;
using CryptoBase.Ciphers.Modes;
using static CryptoBase.Tests.TestUtils;

namespace CryptoBase.Tests.Ciphers.Modes;

public class AesXtsTest
{
	[Test]
	[MatrixDataSource]
	public async Task InvalidInputsAreRejectedBeforeWriting([Matrix] bool decrypt)
	{
		byte[] tweak = new byte[16];
		byte[] source = CreateDeterministicSource(16);
		byte[] destination = new byte[17];
		using XtsMode<AesCipher> crypto = XtsMode<AesCipher>.Create(CreateDeterministicSource(32));

		PrepareDestination(destination);
		await Assert.That(() => Transform(crypto, decrypt, tweak.AsSpan(0, 15), source, destination)).ThrowsExactly<ArgumentOutOfRangeException>().WithParameterName("tweak");
		await Assert.That(destination).All(static value => value is DestinationSentinel);

		await Assert.That(() => Transform(crypto, decrypt, tweak, source.AsSpan(0, 15), destination)).ThrowsExactly<ArgumentOutOfRangeException>();
		await Assert.That(destination).All(static value => value is DestinationSentinel);

		await Assert.That(() => Transform(crypto, decrypt, tweak, source, destination.AsSpan(0, 15))).ThrowsExactly<ArgumentOutOfRangeException>();
		await Assert.That(destination).All(static value => value is DestinationSentinel);
	}

	[Test]
	[MatrixDataSource]
	public async Task InvalidCombinedKeyIsRejected([Matrix(0, 31, 33)] int length)
	{
		await Assert.That(() => XtsMode<AesCipher>.Create(new byte[length])).ThrowsExactly<ArgumentException>();
	}

	[Test]
	public async Task UnequalKeysAreRejected()
	{
		await Assert.That(static () => XtsMode<AesCipher>.Create(new byte[16], new byte[32])).ThrowsExactly<ArgumentOutOfRangeException>();
	}

	[Test]
	[MatrixDataSource]
	public async Task EqualKeysAreRejected([Matrix(16, 24, 32)] int keyLength)
	{
		byte[] key = CreateDeterministicSource(keyLength);

		using (Assert.Multiple())
		{
			await Assert.That(() => XtsMode<AesCipher>.Create(key, key)).ThrowsExactly<ArgumentException>().WithParameterName("tweakKey");
			await Assert.That(() => XtsMode<AesCipher>.Create([.. key, .. key])).ThrowsExactly<ArgumentException>().WithParameterName("key");
		}
	}

	[Test]
	public async Task InvalidKeyLengthTakesPrecedenceOverEqualKeys()
	{
		using (Assert.Multiple())
		{
			await Assert.That(static () => XtsMode<AesCipher>.Create([], [])).ThrowsExactly<ArgumentOutOfRangeException>();
			await Assert.That(static () => XtsMode<AesCipher>.Create(new byte[20], new byte[20])).ThrowsExactly<ArgumentOutOfRangeException>();
			await Assert.That(static () => XtsMode<AesCipher>.Create(new byte[40])).ThrowsExactly<ArgumentOutOfRangeException>();
		}
	}

	[Test]
	public async Task KeysDifferingInLastByteAreAccepted()
	{
		byte[] dataKey = CreateDeterministicSource(32);
		byte[] tweakKey = dataKey.ToArray();
		tweakKey[^1] ^= 1;

		using (Assert.Multiple())
		{
			await Assert.That(() => XtsMode<AesCipher>.Create(dataKey, tweakKey).Dispose()).ThrowsNothing();
			await Assert.That(() => XtsMode<AesCipher>.Create([.. dataKey, .. tweakKey]).Dispose()).ThrowsNothing();
		}
	}

	[Test]
	[MatrixDataSource]
	public async Task PartialOverlapIsRejectedBeforeWriting([Matrix] bool decrypt, [Matrix(0, 1)] int sourceOffset)
	{
		int destinationOffset = 1 - sourceOffset;
		using XtsMode<AesCipher> cipher = XtsMode<AesCipher>.Create(CreateDeterministicSource(32));
		byte[] buffer = CreateDeterministicSource(34);
		byte[] original = buffer.ToArray();
		byte[] tweak = new byte[16];
		await Assert.That(() => Transform(cipher, decrypt, tweak, buffer.AsSpan(sourceOffset, 33), buffer.AsSpan(destinationOffset, 33))).ThrowsExactly<ArgumentException>();
		await Assert.That(buffer).IsEquivalentTo(original, CollectionOrdering.Matching);
	}

	private static void Transform(XtsMode<AesCipher> crypto, bool decrypt, ReadOnlySpan<byte> tweak, ReadOnlySpan<byte> source, Span<byte> destination)
	{
		if (decrypt)
		{
			crypto.Decrypt(tweak, source, destination);
		}
		else
		{
			crypto.Encrypt(tweak, source, destination);
		}
	}
}
