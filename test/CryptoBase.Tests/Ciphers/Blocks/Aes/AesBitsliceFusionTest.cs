using CryptoBase.Ciphers.Blocks.Aes;
using CryptoBase.Ciphers.Modes;
using BclAes = System.Security.Cryptography.Aes;

namespace CryptoBase.Tests.Ciphers.Blocks.Aes;

internal sealed class AesBitsliceFusionTest
{
	[Before(Class)]
	public static void SkipWhenUnavailable()
	{
		Skip.Unless(AesCipherBitslice.IsSupported, "SSE2 is not supported.");
	}

	[Test]
	[GenerateGenericTest(typeof(Encryption))]
	[GenerateGenericTest(typeof(Decryption))]
	[MatrixDataSource]
	public async Task MaskedBatchesAndAliasesMatchBcl<TDirection>([Matrix(16, 24, 32)] int keyLength, [Matrix(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 129)] int blocks, [Matrix] bool xorInput) where TDirection : struct, IBlockDirection
	{
		Random random = new(197 + keyLength);
		byte[] key = new byte[keyLength];
		random.NextBytes(key);
		using BclAes reference = BclAes.Create();
		reference.SetKey(key);
		using AesCipherBitslice crypto = AesCipherBitslice.Create(key);

		await AesTestUtils.AssertMaskedTransformsMatchBcl(reference, random, blocks, TDirection.IsDecrypt, xorInput, TransformWithMask);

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
}
