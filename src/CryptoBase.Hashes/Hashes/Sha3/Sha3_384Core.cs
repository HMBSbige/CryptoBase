namespace CryptoBase.Hashes.Sha3;

/// <summary>
/// Provides the SHA3-384 hash core.
/// </summary>
/// <remarks>
/// Computes SHA3-384 as specified in FIPS 202.
/// HMAC uses the 104-byte sponge rate as its block size, per FIPS 202, Table 3.
/// </remarks>
public struct Sha3_384Core : IHmacHashCore<Sha3_384Core>
{
	private const int HashSizeInBytes = 48;

	private KeccakSponge<KeccakRate104> _sponge;

	/// <inheritdoc />
	public static int HashLength => HashSizeInBytes;

	/// <inheritdoc />
	public static int HmacBlockSize => KeccakRate104.RateInBytes;

	/// <inheritdoc />
	public static void Initialize(out Sha3_384Core core)
	{
		core = default;
	}

	/// <inheritdoc />
	[MethodImpl(MethodImplOptions.AggressiveInlining)]
	public static int HashData(ReadOnlySpan<byte> source, Span<byte> destination)
	{
		return KeccakSponge<KeccakRate104>.HashSha3(source, destination, HashLength);
	}

	/// <inheritdoc />
	[MethodImpl(MethodImplOptions.AggressiveInlining)]
	public void Append(ReadOnlySpan<byte> source)
	{
		_sponge.Absorb(source);
	}

	/// <inheritdoc />
	public void Finalize(Span<byte> destination)
	{
		ArgumentOutOfRangeException.ThrowIfLessThan(destination.Length, HashLength, nameof(destination));
		_sponge.Pad(KeccakDomainSeparator.Sha3);
		_sponge.Squeeze(destination.Slice(0, HashSizeInBytes));
	}
}
