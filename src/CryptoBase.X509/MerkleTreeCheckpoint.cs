using System.Runtime.CompilerServices;

namespace CryptoBase.X509;

/// <summary>
/// Represents a checkpoint of an issuance log of a Merkle Tree CA (draft-ietf-plants-merkle-tree-certs-09, Sec. 5.2): a size of the log and the hash of the tree of its entries up to it.
/// </summary>
/// <remarks>
/// A checkpoint alone shows nothing about the log; the signatures of its cosigners do, which <see cref="MerkleTreeCheckpointSignature" /> represents.
/// </remarks>
public sealed class MerkleTreeCheckpoint
{
	/// <summary>
	/// Initializes a checkpoint.
	/// </summary>
	/// <param name="treeSize">How many entries the tree has, 1 to 2^48-1.</param>
	/// <param name="rootHash">The Merkle Tree Hash of the entries, 32 bytes; the instance holds a copy.</param>
	/// <exception cref="ArgumentOutOfRangeException"><paramref name="treeSize" /> is out of range.</exception>
	/// <exception cref="ArgumentException"><paramref name="rootHash" /> is not 32 bytes long.</exception>
	public MerkleTreeCheckpoint(ulong treeSize, ReadOnlySpan<byte> rootHash)
	{
		CheckTreeSize(treeSize);

		TreeSize = treeSize;
		RootHash = CopyHash(rootHash);
	}

	/// <summary>
	/// Gets how many entries the tree has.
	/// </summary>
	public ulong TreeSize { get; }

	/// <summary>
	/// Gets the Merkle Tree Hash of the entries.
	/// </summary>
	public ReadOnlyMemory<byte> RootHash { get; }

	internal static void CheckTreeSize(ulong treeSize)
	{
		ArgumentOutOfRangeException.ThrowIfZero(treeSize);
		ArgumentOutOfRangeException.ThrowIfGreaterThan(treeSize, MerkleTreeAuthority.MaxTreeSize);
	}

	internal static byte[] CopyHash(ReadOnlySpan<byte> hash, [CallerArgumentExpression(nameof(hash))] string? parameterName = null)
	{
		if (hash.Length is not MerkleTree.HashSize)
		{
			throw new ArgumentException($"The hash has {hash.Length} bytes rather than {MerkleTree.HashSize}.", parameterName);
		}

		return hash.ToArray();
	}
}
