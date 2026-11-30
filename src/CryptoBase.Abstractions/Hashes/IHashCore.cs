namespace CryptoBase.Abstractions.Hashes;

/// <summary>
/// Defines the mutable core of an incremental hash algorithm.
/// </summary>
/// <remarks>
/// The default <see cref="IOneShotHashAlgorithm.HashData" /> initializes a core, appends the source and finalizes it.
/// A core can supply its own, such as a faster path for a complete input, which must give the same hash.
/// </remarks>
/// <typeparam name="TSelf">The implementing core type.</typeparam>
public interface IHashCore<TSelf> : IOneShotHashAlgorithm where TSelf : unmanaged, IHashCore<TSelf>
{
	/// <summary>
	/// Initializes the supplied storage for a new hash computation.
	/// </summary>
	/// <remarks>
	/// The default value of a core is not initialized.
	/// Must not fail.
	/// </remarks>
	/// <param name="core">The storage in which to initialize the core.</param>
	static abstract void Initialize(out TSelf core);

	/// <summary>
	/// Appends <paramref name="source" /> to the current input.
	/// </summary>
	/// <remarks>Must not fail.</remarks>
	/// <param name="source">The data to append.</param>
	void Append(ReadOnlySpan<byte> source);

	/// <summary>
	/// Writes the hash of the current input to the first <see cref="IOneShotHashAlgorithm.HashLength" /> bytes of <paramref name="destination" />.
	/// </summary>
	/// <remarks>Must fail only when <paramref name="destination" /> is too short, and then leave the core and <paramref name="destination" /> unchanged.</remarks>
	/// <param name="destination">The buffer that receives the hash.</param>
	/// <exception cref="ArgumentException"><paramref name="destination" /> is too short.</exception>
	void Finalize(Span<byte> destination);

	static int IOneShotHashAlgorithm.HashData(ReadOnlySpan<byte> source, Span<byte> destination)
	{
		ArgumentOutOfRangeException.ThrowIfLessThan(destination.Length, TSelf.HashLength, nameof(destination));

		TSelf.Initialize(out TSelf core);
		core.Append(source);
		core.Finalize(destination);
		return TSelf.HashLength;
	}
}
