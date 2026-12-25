using CryptoBase.Hashes.Sha2;
using CryptoBase.Platform;

namespace CryptoBase.Hashes;

/// <summary>
/// Computes a one-shot hash with the implementation preferred for this processor and input length.
/// </summary>
public static class PreferredHash
{
	/// <summary>
	/// Computes <typeparamref name="THash" /> over <paramref name="source" />. For <see cref="Sha256Core" /> this uses
	/// <see cref="PlatformSha256" /> when <see cref="PlatformSha256.IsPreferredFor" /> recommends it; otherwise it calls
	/// <typeparamref name="THash" /> directly.
	/// </summary>
	/// <typeparam name="THash">The hash algorithm.</typeparam>
	/// <param name="source">The data to hash.</param>
	/// <param name="destination">The buffer that receives the hash. It may overlap the source and remains unchanged on failure.</param>
	/// <returns>The number of bytes written.</returns>
	/// <exception cref="ArgumentException">The destination is too short.</exception>
	/// <exception cref="CryptographicException">The platform could not compute the hash.</exception>
	[MethodImpl(MethodImplOptions.AggressiveInlining)]
	public static int HashData<THash>(ReadOnlySpan<byte> source, Span<byte> destination) where THash : IOneShotHashAlgorithm
	{
		return typeof(THash) == typeof(Sha256Core) && PlatformSha256.IsPreferredFor(source.Length)
			? PlatformSha256.HashData(source, destination)
			: THash.HashData(source, destination);
	}
}
