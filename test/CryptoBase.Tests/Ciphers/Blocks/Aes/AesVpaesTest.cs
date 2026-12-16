using CryptoBase.Ciphers.Blocks.Aes;
using CryptoBase.Ciphers.Modes;
using BclAes = System.Security.Cryptography.Aes;

namespace CryptoBase.Tests.Ciphers.Blocks.Aes;

internal sealed class AesVpaesTest
{
	[Before(Class)]
	public static void SkipWhenUnavailable()
	{
		Skip.Unless(AesCipherVpaes.IsSupported, "SSSE3 or ARM64 NEON is required.");
	}

	[Test]
	[MatrixDataSource]
	public async Task UnalignedBatchesAndInPlaceTransformsMatchBcl([Matrix(16, 24, 32)] int keyLength, [Matrix(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 15, 16, 17, 63, 64, 65, 257)] int blocks)
	{
		Random random = new(197 + keyLength * 16 + blocks);
		using BclAes reference = BclAes.Create();

		for (int iteration = 0; iteration < 8; ++iteration)
		{
			byte[] key = new byte[keyLength];
			random.NextBytes(key);
			reference.SetKey(key);
			using AesCipherVpaes crypto = AesCipherVpaes.Create(key);
			int sourceOffset = iteration * 7 % 15 + 1;
			int destinationOffset = 16 - sourceOffset;

			await AesTestUtils.AssertUnalignedAndInPlaceTransformsMatchBcl(reference, random, blocks, sourceOffset, destinationOffset, crypto.EncryptBlocks, crypto.DecryptBlocks);
		}
	}

	[Test]
	[MatrixDataSource]
	public async Task AllByteValuesMatchBcl([Matrix(16, 24, 32)] int keyLength)
	{
		byte[] key = TestUtils.CreateDeterministicSource(keyLength);
		using AesCipherVpaes crypto = AesCipherVpaes.Create(key);
		await AesTestUtils.AssertAllByteValuesMatchBcl(key, 16, crypto.EncryptBlocks, crypto.DecryptBlocks);
	}

	[Test]
	[GenerateGenericTest(typeof(Encryption))]
	[GenerateGenericTest(typeof(Decryption))]
	[MatrixDataSource]
	public async Task MaskedBatchesAndAliasesMatchBcl<TDirection>([Matrix(16, 24, 32)] int keyLength, [Matrix] bool xorInput) where TDirection : struct, IBlockDirection
	{
		Random random = new(197 + keyLength);
		byte[] key = new byte[keyLength];
		random.NextBytes(key);
		using BclAes reference = BclAes.Create();
		reference.SetKey(key);
		using AesCipherVpaes crypto = AesCipherVpaes.Create(key);

		foreach (int blocks in new[] { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 15, 16, 17, 63, 64, 65, 257 })
		{
			await AesTestUtils.AssertMaskedTransformsMatchBcl(reference, random, blocks, TDirection.IsDecrypt, xorInput, TransformWithMask);
		}

		void TransformWithMask(ReadOnlySpan<byte> source, ReadOnlySpan<byte> xorOperand, Span<byte> destination)
		{
			if (xorInput)
			{
				AesInputOutputMaskPolicy policy = new(xorOperand);
				crypto.TransformWithPolicy<AesInputOutputMaskPolicy, TDirection>(ref policy, source, destination);
			}
			else
			{
				AesOutputMaskPolicy policy = new(xorOperand);
				crypto.TransformWithPolicy<AesOutputMaskPolicy, TDirection>(ref policy, source, destination);
			}
		}
	}

	[Test]
	[MatrixDataSource]
	public async Task InvalidKeyLengthsAreRejected([Matrix(0, 15, 17, 31, 33)] int length)
	{
		byte[] key = new byte[length];
		await Assert.That(() => AesCipherVpaes.Create(key)).ThrowsExactly<ArgumentOutOfRangeException>().WithParameterName("key");
	}
}
