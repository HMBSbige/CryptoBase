using CryptoBase.Ciphers.Blocks.Aes;
using System.Security.Cryptography;
using BclAes = System.Security.Cryptography.Aes;

namespace CryptoBase.Tests.Ciphers.Blocks.Aes;

public class AesCoreTest
{
	[Test]
	[MatrixDataSource]
	public async Task BatchWidthsMatchSingleBlockReference([Matrix(16, 24, 32)] int keyLength)
	{
		using AesCipher crypto = AesCipher.Create(TestUtils.CreateDeterministicSource(keyLength));

		foreach (int blocks in new[] { 0, 1, 2, 3, 4, 7, 8, 9, 15, 16, 17, 31, 32, 33, 65 })
		{
			byte[] source = TestUtils.CreateDeterministicSource(blocks * 16);
			byte[] expected = new byte[source.Length];

			for (int i = 0; i < source.Length; i += 16)
			{
				crypto.EncryptBlock(source.AsSpan(i, 16), expected.AsSpan(i, 16));
			}

			byte[] actual = new byte[source.Length + 7];
			TestUtils.PrepareDestination(actual);
			crypto.EncryptBlocks(source, actual);
			await TestUtils.AssertOutput(actual, expected);
			byte[] unalignedSource = new byte[source.Length + 1];
			source.CopyTo(unalignedSource, 1);
			byte[] unalignedOutput = new byte[source.Length + 2];
			TestUtils.PrepareDestination(unalignedOutput);
			crypto.EncryptBlocks(unalignedSource.AsSpan(1), unalignedOutput.AsSpan(1));
			await TestUtils.AssertOutput(unalignedOutput, 1, expected);
			crypto.DecryptBlocks(actual.AsSpan(0, source.Length), actual);
			await TestUtils.AssertOutput(actual, source);
			crypto.EncryptBlocks(actual.AsSpan(0, source.Length), actual);
			await TestUtils.AssertOutput(actual, expected);
		}
	}

	[Test]
	[MatrixDataSource]
	public async Task BatchesMatchBcl([Matrix(16, 24, 32)] int keyLength)
	{
		Random random = new(197 + keyLength);
		using BclAes reference = BclAes.Create();

		for (int iteration = 0; iteration < 8; ++iteration)
		{
			byte[] key = new byte[keyLength];
			random.NextBytes(key);
			reference.SetKey(key);
			using AesCipher crypto = AesCipher.Create(key);

			foreach (int blocks in new[] { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 32, 33, 65 })
			{
				int length = blocks * 16;
				byte[] source = new byte[length + 1];
				random.NextBytes(source);
				byte[] expected = reference.EncryptEcb(source.AsSpan(1), PaddingMode.None);
				byte[] actual = TestUtils.CreateGuardedBuffer(1, length, 2);
				crypto.EncryptBlocks(source.AsSpan(1), actual.AsSpan(1));
				await TestUtils.AssertOutput(actual, 1, expected);

				crypto.DecryptBlocks(actual.AsSpan(1, length), actual.AsSpan(1));
				await Assert.That(actual.AsMemory(1, length)).IsEquivalentTo(source.AsSpan(1).ToArray(), CollectionOrdering.Matching);
				crypto.EncryptBlocks(actual.AsSpan(1, length), actual.AsSpan(1));
				await Assert.That(actual.AsMemory(1, length)).IsEquivalentTo(expected, CollectionOrdering.Matching);

				expected = reference.DecryptEcb(source.AsSpan(1), PaddingMode.None);
				crypto.DecryptBlocks(source.AsSpan(1), actual.AsSpan(1));
				await TestUtils.AssertOutput(actual, 1, expected);
			}
		}
	}

	[Test]
	[MatrixDataSource]
	public async Task AllByteValuesMatchBcl([Matrix(16, 24, 32)] int keyLength)
	{
		byte[] key = TestUtils.CreateDeterministicSource(keyLength);
		using AesCipher crypto = AesCipher.Create(key);
		await AesTestUtils.AssertAllByteValuesMatchBcl(key, 64, crypto.EncryptBlocks, crypto.DecryptBlocks);
	}

	[Test]
	[MatrixDataSource]
	public async Task InvalidKeyLengthsAreRejected([Matrix(0, 15, 17, 23, 25, 31, 33)] int length)
	{
		byte[] key = new byte[length];
		await Assert.That(() => AesCipher.Create(key)).ThrowsExactly<ArgumentOutOfRangeException>().WithParameterName("key");
	}
}
