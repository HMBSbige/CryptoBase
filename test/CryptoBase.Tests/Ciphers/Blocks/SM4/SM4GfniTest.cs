using CryptoBase.Ciphers.Blocks.SM4;
using CryptoBase.Ciphers.Modes;
using CryptoBase.Ciphers.Modes.Ctr;
using CryptoBase.Tests.Ciphers.Modes;
using System.Buffers.Binary;
using System.Runtime.Intrinsics;
using static CryptoBase.Tests.TestUtils;

namespace CryptoBase.Tests.Ciphers.Blocks.SM4;

public class SM4GfniTest
{
	[Before(Class)]
	public static void SkipWhenUnavailable()
	{
		Skip.Unless(SM4Gfni.IsSupported, "GFNI is required.");
	}

	[Test]
	[MatrixDataSource]
	public async Task Ctr32WrapsWithoutChangingNonce([Matrix(2u, 0xFFFFFFF1u, 0xFFFFFFF5u, 0xFFFFFFFCu, 0xFFFFFFC0u)] uint initialCounter, [Matrix(32, 112, 240, 1024, 1264, 2048, 4096)] int length, [Matrix] bool inPlace)
	{
		Skip.Unless(SM4Gfni.SupportsModePolicy, "GFNI with 256-bit vectors is required.");

		byte[] key = CreateDeterministicSource(16);
		byte[] initial = CreateDeterministicSource(16);
		BinaryPrimitives.WriteUInt32BigEndian(initial.AsSpan(12), initialCounter);
		using SM4Cipher cipher = SM4Cipher.Create(key);

		byte[] plaintext = CreateDeterministicSource(length);
		byte[] expected = CtrReference.Transform(initial, plaintext, counters => SM4Reference.Transform(key, counters), 32);

		byte[] output = CreateGuardedBuffer(3, plaintext);
		Vector128<byte> counter = Vector128.Create(initial);
		int processed = BlockModeDispatch.XorCtr<SM4Cipher, CtrIncrementer32>(cipher, ref counter, inPlace ? output.AsSpan(3, length) : plaintext, output.AsSpan(3, length));
		await Assert.That(processed).IsEqualTo(length);
		await AssertOutput(output, 3, expected);
		byte[] expectedCounter = (byte[])initial.Clone();
		BinaryPrimitives.WriteUInt32BigEndian(expectedCounter.AsSpan(12), initialCounter + (uint)(length / 16));
		await Assert.That(counter).IsEqualTo(Vector128.Create(expectedCounter));
	}
}
