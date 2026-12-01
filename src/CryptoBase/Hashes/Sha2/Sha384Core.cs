namespace CryptoBase.Hashes.Sha2;

/// <summary>
/// Provides the SHA-384 hash core.
/// </summary>
public struct Sha384Core : IHmacHashCore<Sha384Core>
{
	private const int HashSizeInBytes = 48;
	private const ulong InitialH0 = 0xCBBB9D5DC1059ED8UL;
	private const ulong InitialH1 = 0x629A292A367CD507UL;
	private const ulong InitialH2 = 0x9159015A3070DD17UL;
	private const ulong InitialH3 = 0x152FECD8F70E5939UL;
	private const ulong InitialH4 = 0x67332667FFC00B31UL;
	private const ulong InitialH5 = 0x8EB44A8768581511UL;
	private const ulong InitialH6 = 0xDB0C2E0D64F98FA7UL;
	private const ulong InitialH7 = 0x47B5481DBEFA4FA4UL;

	private Sha512State _state;

	/// <inheritdoc />
	public static int HashLength => HashSizeInBytes;

	/// <inheritdoc />
	public static int HmacBlockSize => Sha512State.BlockSizeInBytes;

	/// <inheritdoc />
	[MethodImpl(MethodImplOptions.AggressiveInlining)]
	public static void Initialize(out Sha384Core core)
	{
		Unsafe.SkipInit(out core);
		core._state.Reset([InitialH0, InitialH1, InitialH2, InitialH3, InitialH4, InitialH5, InitialH6, InitialH7]);
	}

	/// <inheritdoc />
	public static int HashData(ReadOnlySpan<byte> source, Span<byte> destination)
	{
		ArgumentOutOfRangeException.ThrowIfLessThan(destination.Length, HashLength, nameof(destination));
		Initialize(out Sha384Core core);
		core._state.HashData(source, destination, HashLength);
		return HashLength;
	}

	/// <inheritdoc />
	[MethodImpl(MethodImplOptions.AggressiveInlining)]
	public void Append(ReadOnlySpan<byte> source)
	{
		_state.Append(source);
	}

	/// <inheritdoc />
	public void Finalize(Span<byte> destination)
	{
		ArgumentOutOfRangeException.ThrowIfLessThan(destination.Length, HashLength, nameof(destination));
		_state.Finalize(destination, HashLength);
	}
}
