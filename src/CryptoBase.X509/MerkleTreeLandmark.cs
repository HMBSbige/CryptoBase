namespace CryptoBase.X509;

/// <summary>
/// Represents a landmark of an issuance log of a Merkle Tree CA (draft-ietf-plants-merkle-tree-certs-09, Sec. 6.4.1): a size of the log that the CA numbered, so that certificates can refer to the entries up to it.
/// </summary>
/// <remarks>
/// The CA publishes the landmarks of a log without signing them.
/// So a landmark alone makes nothing trusted; <see cref="MerkleTreeLandmarkUpdate" /> has it with the evidence that does.
/// </remarks>
public sealed class MerkleTreeLandmark
{
	/// <summary>
	/// Initializes a landmark.
	/// </summary>
	/// <param name="number">The number of the landmark; a log numbers its landmarks from 0.</param>
	/// <param name="treeSize">How many entries the log had when the CA made the landmark: at least <paramref name="number" />, as each landmark has a larger tree than the one before it, and at most 2^48-1, or 0 for landmark 0.</param>
	/// <param name="expiration">The time after which no certificate of those entries is valid, or <see cref="DateTimeOffset.UnixEpoch" /> for landmark 0; the landmark is active up to and including it.</param>
	/// <exception cref="ArgumentOutOfRangeException"><paramref name="treeSize" /> or <paramref name="expiration" /> is not one that a landmark of <paramref name="number" /> has.</exception>
	public MerkleTreeLandmark(ulong number, ulong treeSize, DateTimeOffset expiration)
	{
		if (number is 0)
		{
			ArgumentOutOfRangeException.ThrowIfNotEqual(treeSize, 0UL);
			ArgumentOutOfRangeException.ThrowIfNotEqual(expiration, DateTimeOffset.UnixEpoch);
		}
		else
		{
			MerkleTreeCheckpoint.CheckTreeSize(treeSize);
			ArgumentOutOfRangeException.ThrowIfLessThan(treeSize, number);
			ArgumentOutOfRangeException.ThrowIfLessThan(expiration, DateTimeOffset.UnixEpoch);
		}

		Number = number;
		TreeSize = treeSize;
		Expiration = expiration;
	}

	/// <summary>
	/// Gets the number of the landmark.
	/// </summary>
	public ulong Number { get; }

	/// <summary>
	/// Gets how many entries the log had when the CA made the landmark.
	/// </summary>
	public ulong TreeSize { get; }

	/// <summary>
	/// Gets the last time at which the landmark is active; landmark 0 never is.
	/// </summary>
	public DateTimeOffset Expiration { get; }

	/// <summary>
	/// Gets the subtrees of the landmark (Secs. 4.5 and 6.4.1 of the draft), in which the entries that the log added since the previous landmark are proven, and of which an update needs the hashes.
	/// </summary>
	/// <remarks>The first subtree may also hold entries before those.</remarks>
	/// <param name="previous">The landmark before this one.</param>
	/// <returns>One subtree or two, each from the index of its first entry to that after its last one; none for landmark 0.</returns>
	/// <exception cref="ArgumentNullException"><paramref name="previous" /> is <see langword="null" />.</exception>
	/// <exception cref="ArgumentException"><paramref name="previous" /> is not the landmark before this one.</exception>
	public IReadOnlyList<(ulong Start, ulong End)> GetSubtrees(MerkleTreeLandmark previous)
	{
		ArgumentNullException.ThrowIfNull(previous);

		if (Number is 0)
		{
			return [];
		}

		CheckFollows(previous, nameof(previous));

		(ulong leftStart, ulong middle) = MerkleTree.Cover(previous.TreeSize, TreeSize);
		return middle < TreeSize ? [(leftStart, middle), (middle, TreeSize)] : [(leftStart, middle)];
	}

	internal bool IsActive(DateTimeOffset time)
	{
		return Number is not 0 && time <= Expiration;
	}

	// Whether a log can have both landmarks, this one after the other: each has a larger tree than the one before it, so that the tree grows by an entry at least with each number, and none expires before an earlier one (Sec. 6.4.1).
	// Neither difference wraps, as the tree of a landmark has at least as many entries as its number.
	internal bool IsAfter(MerkleTreeLandmark other)
	{
		return Number > other.Number && TreeSize - Number >= other.TreeSize - other.Number && Expiration >= other.Expiration;
	}

	internal void CheckFollows(MerkleTreeLandmark previous, string parameterName)
	{
		if (!IsAfter(previous) || Number - previous.Number is not 1)
		{
			throw new ArgumentException($"Landmark {Number} does not follow landmark {previous.Number}: its number has to be the next one, its tree larger and its expiration no earlier.", parameterName);
		}
	}
}
