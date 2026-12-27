namespace CryptoBase.X509;

/// <summary>
/// Represents the signature of a cosigner that shows that it saw a checkpoint of an issuance log (draft-ietf-plants-merkle-tree-certs-09, Secs. 5.3.1 and 7.4): one of the checkpoint itself, or one of a later checkpoint with the proof that the log grew from the one to the other.
/// </summary>
/// <remarks>
/// The cosigner signed the <c>CosignedSubtree</c> of all entries of the checkpoint, and encoded the signature as its algorithm has it.
/// </remarks>
public sealed class MerkleTreeCheckpointSignature
{
	/// <summary>
	/// Initializes a signature of the checkpoint itself.
	/// </summary>
	/// <param name="cosignerId">The ID of the cosigner that signed.</param>
	/// <param name="timestamp">The timestamp that the cosigner signed, in seconds since the Unix epoch, or 0 for none.</param>
	/// <param name="signature">The signature; the instance holds a copy.</param>
	/// <exception cref="ArgumentNullException"><paramref name="cosignerId" /> is <see langword="null" />.</exception>
	public MerkleTreeCheckpointSignature(TrustAnchorId cosignerId, ulong timestamp, ReadOnlySpan<byte> signature)
	{
		ArgumentNullException.ThrowIfNull(cosignerId);

		CosignerId = cosignerId;
		Timestamp = timestamp;
		Signature = signature.ToArray();
	}

	/// <summary>
	/// Initializes a signature of a later checkpoint.
	/// </summary>
	/// <param name="cosignerId">The ID of the cosigner that signed.</param>
	/// <param name="timestamp">The timestamp that the cosigner signed, in seconds since the Unix epoch, or 0 for none.</param>
	/// <param name="signature">The signature of <paramref name="laterCheckpoint" />; the instance holds a copy.</param>
	/// <param name="laterCheckpoint">The checkpoint that the cosigner signed, whose tree is at least as large as that of the other.</param>
	/// <param name="consistencyProof">The hashes of the Merkle consistency proof (RFC 9162, Sec. 2.1.4) between the two, one after another; the instance holds a copy.</param>
	/// <exception cref="ArgumentNullException"><paramref name="cosignerId" /> or <paramref name="laterCheckpoint" /> is <see langword="null" />.</exception>
	/// <exception cref="ArgumentException">The length of <paramref name="consistencyProof" /> is not a multiple of 32 bytes.</exception>
	public MerkleTreeCheckpointSignature(TrustAnchorId cosignerId, ulong timestamp, ReadOnlySpan<byte> signature, MerkleTreeCheckpoint laterCheckpoint, ReadOnlySpan<byte> consistencyProof) : this(cosignerId, timestamp, signature)
	{
		ArgumentNullException.ThrowIfNull(laterCheckpoint);

		LaterCheckpoint = laterCheckpoint;
		ConsistencyProof = MerkleTreeSubtree.CopyProof(consistencyProof);
	}

	/// <summary>
	/// Gets the ID of the cosigner that signed.
	/// </summary>
	public TrustAnchorId CosignerId { get; }

	/// <summary>
	/// Gets the timestamp that the cosigner signed, in seconds since the Unix epoch, or 0 for none.
	/// </summary>
	public ulong Timestamp { get; }

	/// <summary>
	/// Gets the signature.
	/// </summary>
	public ReadOnlyMemory<byte> Signature { get; }

	/// <summary>
	/// Gets the later checkpoint that the cosigner signed, or <see langword="null" /> if it signed the checkpoint itself.
	/// </summary>
	public MerkleTreeCheckpoint? LaterCheckpoint { get; }

	/// <summary>
	/// Gets the hashes of the consistency proof between the checkpoint and <see cref="LaterCheckpoint" />, or empty without one.
	/// </summary>
	public ReadOnlyMemory<byte> ConsistencyProof { get; }
}
