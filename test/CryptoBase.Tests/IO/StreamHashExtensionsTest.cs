using CryptoBase.Abstractions.Hashes;
using CryptoBase.Hashes;
using CryptoBase.Hashes.Blake3;
using CryptoBase.Hashes.Sha2;
using CryptoBase.IO;
using System.Security.Cryptography;
using static CryptoBase.Tests.TestUtils;

namespace CryptoBase.Tests.IO;

public class StreamHashExtensionsTest
{
	[Test]
	[MatrixDataSource]
	public async Task HashDataStartsAtCurrentPosition([Matrix] bool useAsync)
	{
		const int startOffset = 137;
		byte[] source = CreateDeterministicSource(StreamDrain.BufferSize * 2 + 257);
		byte[] expected = SHA256.HashData(source.AsSpan(startOffset));
		byte[] destination = new byte[HashAlgorithm<Sha256Core>.HashLength + 1];
		PrepareDestination(destination);
		using MemoryStream stream = new(source, false);
		stream.Position = startOffset;

		int written = await ComputeSha256Async(stream, destination, useAsync);

		await AssertOutput(destination, expected, written);
		await Assert.That(stream.Position).IsEqualTo(stream.Length);
	}

	[Test]
	[MatrixDataSource]
	public async Task HashDataRejectsShortDestinationBeforeReading([Matrix] bool useAsync)
	{
		byte[] source = CreateDeterministicSource(257);
		byte[] destination = new byte[HashAlgorithm<Sha256Core>.HashLength - 1];
		PrepareDestination(destination);
		using MemoryStream stream = new(source, false);
		stream.Position = 11;

		using (Assert.Multiple())
		{
			await Assert.That(() => ComputeSha256Async(stream, destination, useAsync)).ThrowsExactly<ArgumentOutOfRangeException>().WithParameterName("destination");
			await Assert.That(stream.Position).IsEqualTo(11);
			await Assert.That(destination).All(static value => value is DestinationSentinel);
		}
	}

	[Test]
	[MatrixDataSource]
	public async Task HashDataContinuesAfterShortReads([Matrix(0, 257)] int sourceLength, [Matrix] bool useAsync)
	{
		byte[] source = CreateDeterministicSource(sourceLength);
		byte[] expected = SHA256.HashData(source);
		byte[] destination = new byte[HashAlgorithm<Sha256Core>.HashLength];
		using MemoryStream stream = new LimitedReadMemoryStream(source, 7);

		int written = await ComputeSha256Async(stream, destination, useAsync);

		await AssertOutput(destination, expected, written);
		await Assert.That(stream.Position).IsEqualTo(stream.Length);
	}

	[Test]
	public async Task HashDataRejectsNullAndUnreadableStreamsBeforeWriting()
	{
		byte[] destination = new byte[HashAlgorithm<Sha256Core>.HashLength];
		PrepareDestination(destination);

		using (Assert.Multiple())
		{
			await Assert.That(() => HashAlgorithm<Sha256Core>.HashData((Stream)null!, destination)).ThrowsExactly<ArgumentNullException>().WithParameterName("source");
			await Assert.That(() => HashAlgorithm<Sha256Core>.HashData(new WriteOnlyMemoryStream(), destination)).ThrowsExactly<ArgumentException>().WithParameterName("source");
			await Assert.That(() => HashAlgorithm<Sha256Core>.HashDataAsync(null!, destination).AsTask()).ThrowsExactly<ArgumentNullException>().WithParameterName("source");
			await Assert.That(() => HashAlgorithm<Sha256Core>.HashDataAsync(new WriteOnlyMemoryStream(), destination).AsTask()).ThrowsExactly<ArgumentException>().WithParameterName("source");
			await Assert.That(destination).All(static value => value is DestinationSentinel);
		}
	}

	[Test]
	public async Task AppendRejectsNullArgumentsAndUnreadableStreams()
	{
		using HashAlgorithm<Sha256Core> hasher = HashAlgorithm<Sha256Core>.Create();
		HashAlgorithm<Sha256Core>? nullHasher = null;
		using MemoryStream stream = new(CreateDeterministicSource(257), false);
		stream.Position = 11;

		using (Assert.Multiple())
		{
			await Assert.That(() => nullHasher!.Append(stream)).ThrowsExactly<ArgumentNullException>().WithParameterName("hasher");
			await Assert.That(() => nullHasher!.AppendAsync(stream).AsTask()).ThrowsExactly<ArgumentNullException>().WithParameterName("hasher");
			await Assert.That(() => hasher.Append((Stream)null!)).ThrowsExactly<ArgumentNullException>().WithParameterName("source");
			await Assert.That(() => hasher.AppendAsync(null!).AsTask()).ThrowsExactly<ArgumentNullException>().WithParameterName("source");
			await Assert.That(() => hasher.Append(new WriteOnlyMemoryStream())).ThrowsExactly<ArgumentException>().WithParameterName("source");
			await Assert.That(() => hasher.AppendAsync(new WriteOnlyMemoryStream()).AsTask()).ThrowsExactly<ArgumentException>().WithParameterName("source");
			await Assert.That(stream.Position).IsEqualTo(11);
			await AssertCurrentHash(hasher, SHA256.HashData(ReadOnlySpan<byte>.Empty));
		}
	}

	[Test]
	public async Task HashDataAsyncHonorsPreCanceledTokenBeforeReading()
	{
		byte[] source = CreateDeterministicSource(257);
		byte[] destination = new byte[HashAlgorithm<Sha256Core>.HashLength];
		PrepareDestination(destination);
		using MemoryStream stream = new(source, false);
		using CancellationTokenSource cancellation = new();
		cancellation.Cancel();

		OperationCanceledException exception = (await Assert.That(() => HashAlgorithm<Sha256Core>.HashDataAsync(stream, destination, cancellation.Token).AsTask()).Throws<OperationCanceledException>())!;

		using (Assert.Multiple())
		{
			await Assert.That(exception.CancellationToken).IsEqualTo(cancellation.Token);
			await Assert.That(stream.Position).IsZero();
			await Assert.That(destination).All(static value => value is DestinationSentinel);
		}
	}

	[Test]
	public async Task AppendAsyncHonorsPreCanceledTokenBeforeReading()
	{
		using HashAlgorithm<Sha256Core> hasher = HashAlgorithm<Sha256Core>.Create();
		using MemoryStream stream = new(CreateDeterministicSource(257), false);
		using CancellationTokenSource cancellation = new();
		cancellation.Cancel();

		OperationCanceledException exception = (await Assert.That(() => hasher.AppendAsync(stream, cancellation.Token).AsTask()).Throws<OperationCanceledException>())!;

		using (Assert.Multiple())
		{
			await Assert.That(exception.CancellationToken).IsEqualTo(cancellation.Token);
			await Assert.That(stream.Position).IsZero();
			await AssertCurrentHash(hasher, SHA256.HashData(ReadOnlySpan<byte>.Empty));
		}
	}

	[Test]
	[MatrixDataSource]
	public async Task AppendMixesWithSpanAppend([Matrix] bool useAsync)
	{
		const int startOffset = 5;
		byte[] header = CreateDeterministicSource(19);
		byte[] body = CreateDeterministicSource(4096 * 2 + 33);
		byte[] trailer = CreateDeterministicSource(7);
		byte[] expected = SHA256.HashData(Concat(Concat(header, body.AsSpan(startOffset)), trailer));
		using HashAlgorithm<Sha256Core> hasher = HashAlgorithm<Sha256Core>.Create();
		using MemoryStream stream = new LimitedReadMemoryStream(body, 1000);
		stream.Position = startOffset;

		hasher.Append(header);
		await AppendAsync(hasher, stream, useAsync);
		hasher.Append(trailer);

		await AssertCurrentHash(hasher, expected);
		await Assert.That(stream.Position).IsEqualTo(stream.Length);
	}

	[Test]
	[MatrixDataSource]
	public async Task GetCurrentHashAfterAppendKeepsState([Matrix] bool useAsync)
	{
		byte[] first = CreateDeterministicSource(StreamDrain.BufferSize + 1);
		byte[] second = CreateDeterministicSource(31);
		using HashAlgorithm<Sha256Core> hasher = HashAlgorithm<Sha256Core>.Create();
		using MemoryStream stream = new(first, false);

		await AppendAsync(hasher, stream, useAsync);

		await AssertCurrentHash(hasher, SHA256.HashData(first));

		hasher.Append(second);

		await AssertCurrentHash(hasher, SHA256.HashData(Concat(first, second)));
	}

	[Test]
	[MatrixDataSource]
	public async Task HashDataSupportsBlake3([Matrix(0, 1023, 1024, 1025, StreamDrain.BufferSize * 3 + 1)] int sourceLength, [Matrix] bool useAsync)
	{
		byte[] source = CreateDeterministicSource(sourceLength);
		byte[] expected = new byte[Blake3HashAlgorithm.HashLength];
		Blake3HashAlgorithm.HashData(source, expected);
		byte[] destination = new byte[Blake3HashAlgorithm.HashLength + 1];
		PrepareDestination(destination);
		using MemoryStream stream = new(source, false);

		int written = useAsync
			? await Blake3HashAlgorithm.HashDataAsync(stream, destination)
			: Blake3HashAlgorithm.HashData(stream, destination);

		await AssertOutput(destination, expected, written);
		await Assert.That(stream.Position).IsEqualTo(stream.Length);
	}

	[Test]
	[GenerateGenericTest(typeof(HashAlgorithm<Sha256Core>))]
	[GenerateGenericTest(typeof(Blake3HashAlgorithm))]
	[MatrixDataSource]
	public async Task AppendRejectsDisposedHasherBeforeReading<TAlgorithm>([Matrix] AppendSourceKind kind, [Matrix] bool useAsync) where TAlgorithm : class, IHashAlgorithm<TAlgorithm>
	{
		using Stream stream = AppendSources.Create(kind);
		long position = stream.Position;
		TAlgorithm hasher = TAlgorithm.Create();
		hasher.Dispose();

		await Assert.That(() => AppendAsync(hasher, stream, useAsync)).ThrowsExactly<ObjectDisposedException>();
		await Assert.That(stream.Position).IsEqualTo(position);
	}

	[Test]
	[MatrixDataSource]
	public async Task AppendOfEmptyStreamLeavesHashUnchanged([Matrix(AppendSourceKind.NullStream, AppendSourceKind.EmptyStream, AppendSourceKind.StreamAtEnd)] AppendSourceKind kind, [Matrix] bool useAsync)
	{
		byte[] source = CreateDeterministicSource(37);
		byte[] blake3Expected = new byte[Blake3HashAlgorithm.HashLength];
		Blake3HashAlgorithm.HashData(source, blake3Expected);
		using HashAlgorithm<Sha256Core> hasher = HashAlgorithm<Sha256Core>.Create();
		using Blake3HashAlgorithm blake3 = Blake3HashAlgorithm.Create();
		using Stream stream = AppendSources.Create(kind);

		hasher.Append(source);
		blake3.Append(source);
		await AppendAsync(hasher, stream, useAsync);
		await AppendAsync(blake3, stream, useAsync);

		await AssertCurrentHash(hasher, SHA256.HashData(source));
		await AssertCurrentHash(blake3, blake3Expected);
	}

	private static async Task<int> ComputeSha256Async(Stream stream, byte[] destination, bool useAsync)
	{
		return useAsync ? await HashAlgorithm<Sha256Core>.HashDataAsync(stream, destination) : HashAlgorithm<Sha256Core>.HashData(stream, destination);
	}

	private static async Task AppendAsync<TAlgorithm>(TAlgorithm hasher, Stream stream, bool useAsync) where TAlgorithm : class, IHashAlgorithm<TAlgorithm>
	{
		if (useAsync)
		{
			await hasher.AppendAsync(stream);
		}
		else
		{
			hasher.Append(stream);
		}
	}

	private static async Task AssertCurrentHash<TAlgorithm>(TAlgorithm hasher, byte[] expected) where TAlgorithm : class, IHashAlgorithm<TAlgorithm>
	{
		byte[] actual = new byte[TAlgorithm.HashLength];
		hasher.GetCurrentHash(actual);
		await Assert.That(actual).IsEquivalentTo(expected, CollectionOrdering.Matching);
	}
}
