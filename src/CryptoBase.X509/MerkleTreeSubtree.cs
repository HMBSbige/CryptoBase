using System.Runtime.CompilerServices;

namespace CryptoBase.X509;

/// <summary>
/// Represents a subtree of an issuance log of a Merkle Tree CA, with the proof that it is one of the tree of a checkpoint (draft-ietf-plants-merkle-tree-certs-09, Secs. 4.4 and 7.4).
/// </summary>
public sealed class MerkleTreeSubtree
{
	/// <summary>
	/// Initializes a subtree.
	/// </summary>
	/// <param name="start">The index of the first entry of the subtree.</param>
	/// <param name="end">The index after that of the last entry of the subtree, greater than <paramref name="start" /> and at most 2^48-1.</param>
	/// <param name="hash">The hash of the subtree, 32 bytes; the instance holds a copy.</param>
	/// <param name="consistencyProof">The hashes of the subtree consistency proof between the subtree and the checkpoint, one after another; the instance holds a copy.</param>
	/// <exception cref="ArgumentException"><paramref name="start" /> and <paramref name="end" /> are not those of a subtree with an entry, <paramref name="hash" /> is not 32 bytes long, or the length of <paramref name="consistencyProof" /> is not a multiple of 32 bytes.</exception>
	public MerkleTreeSubtree(ulong start, ulong end, ReadOnlySpan<byte> hash, ReadOnlySpan<byte> consistencyProof)
	{
		if (start >= end || end > MerkleTreeAuthority.MaxTreeSize || !MerkleTree.IsValidSubtree(start, end))
		{
			throw new ArgumentException($"The interval [{start}, {end}) is not one of a subtree of a log, or is empty.", nameof(end));
		}

		Start = start;
		End = end;
		Hash = MerkleTreeCheckpoint.CopyHash(hash);
		ConsistencyProof = CopyProof(consistencyProof);
	}

	/// <summary>
	/// Gets the index of the first entry of the subtree.
	/// </summary>
	public ulong Start { get; }

	/// <summary>
	/// Gets the index after that of the last entry of the subtree.
	/// </summary>
	public ulong End { get; }

	/// <summary>
	/// Gets the hash of the subtree.
	/// </summary>
	public ReadOnlyMemory<byte> Hash { get; }

	/// <summary>
	/// Gets the hashes of the subtree consistency proof.
	/// </summary>
	public ReadOnlyMemory<byte> ConsistencyProof { get; }

	internal static byte[] CopyProof(ReadOnlySpan<byte> proof, [CallerArgumentExpression(nameof(proof))] string? parameterName = null)
	{
		if (proof.Length % MerkleTree.HashSize is not 0)
		{
			throw new ArgumentException($"The proof has {proof.Length} bytes, which is not a multiple of {MerkleTree.HashSize}.", parameterName);
		}

		return proof.ToArray();
	}
}
