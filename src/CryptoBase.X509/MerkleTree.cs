using CryptoBase.Hashes;
using CryptoBase.Hashes.Sha2;
using System.Numerics;

namespace CryptoBase.X509;

// The Merkle Trees of RFC 9162, Sec. 2.1, with SHA-256, and their subtrees (draft-ietf-plants-merkle-tree-certs-09, Sec. 4), of any size that 64 bits hold.
// A subtree [start, end) has the entries from start to before end; a proof is its hashes, one after another.
// Callers give hashes of HashSize bytes, while a proof may have any length and any content.
// The methods take the steps of the draft in order and name the variables as it does, so that they can be held against its text.
internal static class MerkleTree
{
	public const int HashSize = SHA256.HashSizeInBytes;

	// Sec. 4.1: whether [start, end) is a subtree, whatever the tree.
	// An empty interval is one, wherever it starts.
	public static bool IsValidSubtree(ulong start, ulong end)
	{
		// BIT_CEIL of a size above 2^63 is 2^64, for which RoundUpToPowerOf2 gives 0, so that the mask has all 64 bits.
		return start == end || start < end && (start & BitOperations.RoundUpToPowerOf2(end - start) - 1) is 0;
	}

	// Sec. 4.3.2: the hash that a subtree has if it holds, at index, the entry whose hash is entryHash, or false if the evaluation fails.
	// It always fails for an empty subtree, which holds no entry.
	public static bool TryEvaluateInclusionProof(ulong index, ReadOnlySpan<byte> entryHash, ulong start, ulong end, ReadOnlySpan<byte> proof, Span<byte> subtreeHash)
	{
		if (!IsValidSubtree(start, end) || index < start || index >= end || proof.Length % HashSize is not 0)
		{
			return false;
		}

		ulong fn = index - start;
		ulong sn = end - start - 1;
		Span<byte> r = subtreeHash;
		entryHash.CopyTo(r);

		while (!proof.IsEmpty)
		{
			if (sn is 0)
			{
				return false;
			}

			ReadOnlySpan<byte> p = proof.Slice(0, HashSize);
			proof = proof.Slice(HashSize);

			if ((fn & 1) is not 0 || fn == sn)
			{
				HashNode(p, r, r);

				// It ends, as fn is not 0 here.
				while ((fn & 1) is 0)
				{
					(fn, sn) = (fn >> 1, sn >> 1);
				}
			}
			else
			{
				HashNode(r, p, r);
			}

			(fn, sn) = (fn >> 1, sn >> 1);
		}

		return sn is 0;
	}

	// Sec. 4.4.3: whether the entries of the subtree whose hash is subtreeHash are those of the tree of treeSize entries whose hash is rootHash.
	// A subtree that starts at 0 is itself a tree, and the proof then the consistency proof of RFC 9162, Sec. 2.1.4.
	// An empty subtree is in every tree, so that true for one says nothing about rootHash: a caller that goes on to trust what it verified refuses empty subtrees first.
	public static bool VerifyConsistencyProof(ulong start, ulong end, ReadOnlySpan<byte> subtreeHash, ulong treeSize, ReadOnlySpan<byte> rootHash, ReadOnlySpan<byte> proof)
	{
		if (!IsValidSubtree(start, end) || end > treeSize || proof.Length % HashSize is not 0)
		{
			return false;
		}

		Span<byte> fr = stackalloc byte[HashSize];
		Span<byte> sr = stackalloc byte[HashSize];

		if (start == end)
		{
			PreferredHash.HashData<Sha256Core>([], fr);
			return proof.IsEmpty && fr.SequenceEqual(subtreeHash);
		}

		ulong fn = start;
		ulong sn = end - 1;
		ulong tn = treeSize - 1;

		// Steps 4 and 5: sn is tn if the subtree ends with the tree.
		while (fn != sn && (end == treeSize || (sn & 1) is not 0))
		{
			(fn, sn, tn) = (fn >> 1, sn >> 1, tn >> 1);
		}

		if (fn == sn)
		{
			subtreeHash.CopyTo(fr);
		}
		else if (proof.IsEmpty)
		{
			return false;
		}
		else
		{
			proof.Slice(0, HashSize).CopyTo(fr);
			proof = proof.Slice(HashSize);
		}

		fr.CopyTo(sr);

		while (!proof.IsEmpty)
		{
			if (tn is 0)
			{
				return false;
			}

			ReadOnlySpan<byte> c = proof.Slice(0, HashSize);
			proof = proof.Slice(HashSize);

			if ((sn & 1) is not 0 || sn == tn)
			{
				if (fn < sn)
				{
					HashNode(c, fr, fr);
				}

				HashNode(c, sr, sr);

				// It ends, as sn is not 0 here.
				while ((sn & 1) is 0)
				{
					(fn, sn, tn) = (fn >> 1, sn >> 1, tn >> 1);
				}
			}
			else
			{
				HashNode(sr, c, sr);
			}

			(fn, sn, tn) = (fn >> 1, sn >> 1, tn >> 1);
		}

		return tn is 0 && fr.SequenceEqual(subtreeHash) && sr.SequenceEqual(rootHash);
	}

	// Sec. 4.5.1: the two subtrees that cover the interval [start, end), [LeftStart, Middle) and [Middle, end), of which the left one may start before start.
	// The right one is empty if the interval has one entry, and both are if it has none.
	// If end is before start, the left one is [start, end) again, which is no subtree.
	public static (ulong LeftStart, ulong Middle) Cover(ulong start, ulong end)
	{
		if (start >= end || end - start is 1)
		{
			return (start, end);
		}

		ulong last = end - 1;
		int split = BitOperations.Log2(start ^ last);
		int leftSplit = 64 - BitOperations.LeadingZeroCount(~start & (1UL << split) - 1);
		return (start >> leftSplit << leftSplit, last >> split << split);
	}

	// HASH(0x01 || left || right).
	private static void HashNode(ReadOnlySpan<byte> left, ReadOnlySpan<byte> right, Span<byte> destination)
	{
		Span<byte> node = stackalloc byte[1 + 2 * HashSize];
		node[0] = 0x01;
		left.Slice(0, HashSize).CopyTo(node.Slice(1));
		right.Slice(0, HashSize).CopyTo(node.Slice(1 + HashSize));
		PreferredHash.HashData<Sha256Core>(node, destination);
	}
}
