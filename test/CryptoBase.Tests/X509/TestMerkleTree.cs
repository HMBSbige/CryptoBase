using System.Security.Cryptography;

namespace CryptoBase.Tests.X509;

// A Merkle Tree over entries, by the recursive definitions of RFC 9162, Sec. 2.1, and of draft-ietf-plants-merkle-tree-certs-09, Secs. 4.3 and 4.4.1.
// It shares no code with the package, and it computes every hash again each time, so it is for trees of some hundreds of entries.
internal sealed class TestMerkleTree(IReadOnlyList<byte[]> entries)
{
	public int Size => entries.Count;

	// MTH(D[start:end]).
	public byte[] Hash(int start, int end)
	{
		ArgumentOutOfRangeException.ThrowIfGreaterThan(start, end);

		if (start == end)
		{
			return SHA256.HashData([]);
		}

		if (end - start is 1)
		{
			return SHA256.HashData([0x00, .. entries[start]]);
		}

		int middle = Split(start, end);
		return SHA256.HashData([0x01, .. Hash(start, middle), .. Hash(middle, end)]);
	}

	// PATH(index - start, D[start:end]), the hashes one after another.
	public byte[] InclusionProof(int index, int start, int end)
	{
		ArgumentOutOfRangeException.ThrowIfLessThan(index, start);
		ArgumentOutOfRangeException.ThrowIfGreaterThanOrEqual(index, end);

		if (end - start is 1)
		{
			return [];
		}

		int middle = Split(start, end);
		return index < middle ? [.. InclusionProof(index, start, middle), .. Hash(middle, end)] : [.. InclusionProof(index, middle, end), .. Hash(start, middle)];
	}

	// SUBTREE_PROOF(start, end, D_size), the hashes one after another.
	public byte[] ConsistencyProof(int start, int end, int size)
	{
		ArgumentOutOfRangeException.ThrowIfGreaterThan(start, end);
		ArgumentOutOfRangeException.ThrowIfGreaterThan(end, size);
		return start == end ? [] : Subproof(start, end, 0, size, true);
	}

	// SUBTREE_SUBPROOF(start - low, end - low, D[low:high], known).
	private byte[] Subproof(int start, int end, int low, int high, bool known)
	{
		if (start == low && end == high)
		{
			return known ? [] : Hash(low, high);
		}

		int middle = Split(low, high);

		if (end <= middle)
		{
			return [.. Subproof(start, end, low, middle, known), .. Hash(middle, high)];
		}

		if (middle <= start)
		{
			return [.. Subproof(start, end, middle, high, known), .. Hash(low, middle)];
		}

		// An interval on both sides of the middle is a subtree only if it starts with the tree.
		ArgumentOutOfRangeException.ThrowIfNotEqual(start, low);
		return [.. Subproof(middle, end, middle, high, false), .. Hash(low, middle)];
	}

	// The first entry of the right child of D[start:end], which comes after k others, the largest power of two smaller than the number of entries.
	private static int Split(int start, int end)
	{
		int k = 1;

		while (2 * k < end - start)
		{
			k *= 2;
		}

		return start + k;
	}
}
