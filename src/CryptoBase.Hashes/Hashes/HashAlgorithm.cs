namespace CryptoBase.Hashes;

/// <summary>
/// Provides one-shot and incremental hashing.
/// </summary>
/// <typeparam name="TCore">The hash core used to compute the hash.</typeparam>
public sealed class HashAlgorithm<TCore> : IHashAlgorithm<HashAlgorithm<TCore>> where TCore : unmanaged, IHashCore<TCore>
{
	private TCore _state;
	private bool _disposed;

	private HashAlgorithm()
	{
		TCore.Initialize(out _state);
	}

	/// <inheritdoc />
	public static int HashLength => TCore.HashLength;

	/// <inheritdoc />
	public static HashAlgorithm<TCore> Create()
	{
		return new HashAlgorithm<TCore>();
	}

	/// <inheritdoc />
	public static int HashData(ReadOnlySpan<byte> source, Span<byte> destination)
	{
		return TCore.HashData(source, destination);
	}

	/// <inheritdoc />
	[MethodImpl(MethodImplOptions.AggressiveInlining)]
	public void Append(ReadOnlySpan<byte> source)
	{
		ObjectDisposedException.ThrowIf(_disposed, this);
		_state.Append(source);
	}

	/// <inheritdoc />
	public void Reset()
	{
		ObjectDisposedException.ThrowIf(_disposed, this);

		TCore.Initialize(out _state);
	}

	/// <inheritdoc />
	[MethodImpl(MethodImplOptions.NoInlining)]
	public int GetCurrentHash(Span<byte> destination)
	{
		ObjectDisposedException.ThrowIf(_disposed, this);
		ArgumentOutOfRangeException.ThrowIfLessThan(destination.Length, TCore.HashLength, nameof(destination));

		TCore state = _state;
		state.Finalize(destination);
		return TCore.HashLength;
	}

	/// <inheritdoc />
	[MethodImpl(MethodImplOptions.NoInlining)]
	public int GetHashAndReset(Span<byte> destination)
	{
		ObjectDisposedException.ThrowIf(_disposed, this);
		ArgumentOutOfRangeException.ThrowIfLessThan(destination.Length, TCore.HashLength, nameof(destination));

		_state.Finalize(destination);
		TCore.Initialize(out _state);
		return TCore.HashLength;
	}

	/// <inheritdoc />
	[MethodImpl(MethodImplOptions.AggressiveInlining)]
	public void Dispose()
	{
		_disposed = true;
	}
}
