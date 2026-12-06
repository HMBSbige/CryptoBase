using CryptoBase.IO;
using System.Security.Cryptography;
using static CryptoBase.Tests.IO.StreamTestUtils;
using static CryptoBase.Tests.TestUtils;
using HmacSha256 = CryptoBase.Macs.Hmac.HmacAlgorithm<CryptoBase.Hashes.Sha2.Sha256Core>;

namespace CryptoBase.Tests.IO;

public class MacStreamTest
{
	// Longer than the SHA-256 block size, so HMAC hashes the key first.
	private static readonly byte[] Key = CreateDeterministicSource(97);

	[Test]
	public async Task ReadByteAndWriteByteAuthenticateEachByte()
	{
		byte[] source = CreateDeterministicSource(37);
		byte[] expected = HMACSHA256.HashData(Key, source);
		using MemoryStream readInner = new(source, false);
		using MacStream<HmacSha256> reader = MacStream.Create(readInner, HmacSha256.Create(Key));
		using MemoryStream writeInner = new();
		using MacStream<HmacSha256> writer = MacStream.Create(writeInner, HmacSha256.Create(Key), true);
		int value;

		while ((value = reader.ReadByte()) >= 0)
		{
			writer.WriteByte((byte)value);
		}

		byte[] readMac = new byte[HmacSha256.MacLength];
		byte[] writeMac = new byte[HmacSha256.MacLength];
		reader.GetCurrentMac(readMac);
		writer.GetCurrentMac(writeMac);

		using (Assert.Multiple())
		{
			await Assert.That(reader.ReadByte()).IsEqualTo(-1);
			await Assert.That(readMac).IsEquivalentTo(expected, CollectionOrdering.Matching);
			await Assert.That(writeMac).IsEquivalentTo(expected, CollectionOrdering.Matching);
			await Assert.That(writeInner.ToArray()).IsEquivalentTo(source, CollectionOrdering.Matching);
		}
	}

	[Test]
	public async Task GetCurrentMacReflectsPrefixWithoutChangingState()
	{
		byte[] source = CreateDeterministicSource(1000);
		using MemoryStream inner = new();
		using MacStream<HmacSha256> authenticating = MacStream.Create(inner, HmacSha256.Create(Key));
		byte[] prefixMac = new byte[HmacSha256.MacLength];
		byte[] fullMac = new byte[HmacSha256.MacLength];

		authenticating.Write(source.AsSpan(0, 333));
		authenticating.GetCurrentMac(prefixMac);
		authenticating.Write(source.AsSpan(333));
		authenticating.GetCurrentMac(fullMac);

		using (Assert.Multiple())
		{
			await Assert.That(prefixMac).IsEquivalentTo(HMACSHA256.HashData(Key, source.AsSpan(0, 333)), CollectionOrdering.Matching);
			await Assert.That(fullMac).IsEquivalentTo(HMACSHA256.HashData(Key, source), CollectionOrdering.Matching);
		}
	}

	[Test]
	public async Task GetMacAndResetAndResetStartANewMacWithTheSameKey()
	{
		byte[] source = CreateDeterministicSource(1000);
		using MemoryStream inner = new();
		using MacStream<HmacSha256> authenticating = MacStream.Create(inner, HmacSha256.Create(Key));
		byte[] firstMac = new byte[HmacSha256.MacLength];
		byte[] secondMac = new byte[HmacSha256.MacLength];
		byte[] thirdMac = new byte[HmacSha256.MacLength];

		authenticating.Write(source.AsSpan(0, 400));
		authenticating.GetMacAndReset(firstMac);
		authenticating.Write(source.AsSpan(400, 300));
		authenticating.GetCurrentMac(secondMac);
		authenticating.Reset();
		authenticating.Write(source.AsSpan(700));
		authenticating.GetCurrentMac(thirdMac);

		using (Assert.Multiple())
		{
			await Assert.That(firstMac).IsEquivalentTo(HMACSHA256.HashData(Key, source.AsSpan(0, 400)), CollectionOrdering.Matching);
			await Assert.That(secondMac).IsEquivalentTo(HMACSHA256.HashData(Key, source.AsSpan(400, 300)), CollectionOrdering.Matching);
			await Assert.That(thirdMac).IsEquivalentTo(HMACSHA256.HashData(Key, source.AsSpan(700)), CollectionOrdering.Matching);
			await Assert.That(inner.ToArray()).IsEquivalentTo(source, CollectionOrdering.Matching);
		}
	}

	[Test]
	public async Task PreSeededMacAuthenticatesHeaderThenBody()
	{
		byte[] header = CreateDeterministicSource(19);
		byte[] body = CreateDeterministicSource(4097);
		byte[] expected = HMACSHA256.HashData(Key, Concat(header, body));
		HmacSha256 mac = HmacSha256.Create(Key);
		mac.Append(header);
		using MemoryStream inner = new(body, false);
		using MacStream<HmacSha256> authenticating = MacStream.Create(inner, mac);

		authenticating.CopyTo(Stream.Null);

		byte[] actual = new byte[HmacSha256.MacLength];
		authenticating.GetCurrentMac(actual);

		await Assert.That(actual).IsEquivalentTo(expected, CollectionOrdering.Matching);
	}

	[Test]
	[MatrixDataSource]
	public async Task DisposeHonorsLeaveOpenAndDisposesMac([Matrix] bool leaveOpen, [Matrix] bool useAsync)
	{
		using MemoryStream inner = new();
		HmacSha256 mac = HmacSha256.Create(Key);
		MacStream<HmacSha256> authenticating = MacStream.Create(inner, mac, leaveOpen);

		await DisposeAsync(authenticating, useAsync);
		await DisposeAsync(authenticating, useAsync);

		using (Assert.Multiple())
		{
			await Assert.That(inner.CanRead).IsEqualTo(leaveOpen);
			await Assert.That(authenticating.CanRead).IsFalse();
			await Assert.That(authenticating.CanWrite).IsFalse();
			await Assert.That(() => mac.Append([1])).ThrowsExactly<ObjectDisposedException>();
			await Assert.That(() => authenticating.GetCurrentMac(new byte[HmacSha256.MacLength])).ThrowsExactly<ObjectDisposedException>();
			await Assert.That(() => authenticating.GetMacAndReset(new byte[HmacSha256.MacLength])).ThrowsExactly<ObjectDisposedException>();
		}
	}

	[Test]
	public async Task ConstructorRejectsNullArguments()
	{
		using MemoryStream inner = new();
		using HmacSha256 mac = HmacSha256.Create(Key);

		using (Assert.Multiple())
		{
			await Assert.That(() => MacStream.Create(null!, mac)).ThrowsExactly<ArgumentNullException>().WithParameterName("inner");
			await Assert.That(() => MacStream.Create<HmacSha256>(inner, null!)).ThrowsExactly<ArgumentNullException>().WithParameterName("mac");
			await Assert.That(() => new MacStream<HmacSha256>(null!, mac)).ThrowsExactly<ArgumentNullException>().WithParameterName("inner");
			await Assert.That(() => new MacStream<HmacSha256>(inner, null!)).ThrowsExactly<ArgumentNullException>().WithParameterName("mac");
			await Assert.That(inner.CanRead).IsTrue();
		}
	}
}
