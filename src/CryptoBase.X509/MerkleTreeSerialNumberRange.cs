namespace CryptoBase.X509;

/// <summary>
/// Represents a range of the serial numbers of the certificates of a Merkle Tree CA (draft-ietf-plants-merkle-tree-certs-09, Secs. 6.2 and 7.5), both ends included.
/// </summary>
/// <remarks>
/// The serial number of such a certificate has the number of its issuance log above its low 48 bits, which are the index of its entry in the log.
/// So a range names entries of a log, as <see cref="FromLog" /> makes it, or whole logs.
/// </remarks>
public readonly record struct MerkleTreeSerialNumberRange
{
	/// <summary>
	/// Initializes a range of serial numbers.
	/// </summary>
	/// <param name="first">The first serial number of the range.</param>
	/// <param name="last">The last serial number of the range.</param>
	/// <exception cref="ArgumentOutOfRangeException"><paramref name="last" /> is less than <paramref name="first" />.</exception>
	public MerkleTreeSerialNumberRange(ulong first, ulong last)
	{
		ArgumentOutOfRangeException.ThrowIfLessThan(last, first);

		First = first;
		Last = last;
	}

	/// <summary>
	/// Gets the first serial number of the range.
	/// </summary>
	public ulong First { get; }

	/// <summary>
	/// Gets the last serial number of the range.
	/// </summary>
	public ulong Last { get; }

	/// <summary>
	/// Creates the range of the serial numbers of the entries of an issuance log from one index to another, or to the end of the log.
	/// </summary>
	/// <param name="logNumber">The number of the log, 1 to 65535.</param>
	/// <param name="firstIndex">The index of the first entry of the range, at most <paramref name="lastIndex" />.</param>
	/// <param name="lastIndex">The index of the last entry of the range, at most 2^48-1, which is that of no entry and by default ends the range with the log.</param>
	/// <returns>The range.</returns>
	/// <exception cref="ArgumentOutOfRangeException"><paramref name="logNumber" />, <paramref name="firstIndex" /> or <paramref name="lastIndex" /> is out of range.</exception>
	public static MerkleTreeSerialNumberRange FromLog(int logNumber, ulong firstIndex = 0, ulong lastIndex = MerkleTreeAuthority.MaxTreeSize)
	{
		MerkleTreeAuthority.CheckLogNumber(logNumber);
		ArgumentOutOfRangeException.ThrowIfGreaterThan(lastIndex, MerkleTreeAuthority.MaxTreeSize);
		ArgumentOutOfRangeException.ThrowIfGreaterThan(firstIndex, lastIndex);

		ulong log = (ulong)logNumber << MerkleTreeAuthority.IndexBits;
		return new MerkleTreeSerialNumberRange(log | firstIndex, log | lastIndex);
	}
}
