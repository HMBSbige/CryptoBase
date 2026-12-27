using CryptoBase.X509;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using static CryptoBase.Tests.TestUtils;

namespace CryptoBase.Tests.X509;

// The first eight tests are the test vectors of draft-ietf-plants-merkle-tree-certs-09, App. C, and the others what these leave out.
public partial class MerkleTreeTest
{
	private const int HashSize = 32;

	// App. C.1 goes through the trees of up to 130 entries, d[0] = 0x00, d[1] = 0x01, ..., and has the hash of the lines that describe every case.
	private const int MaxSize = 130;

	private static readonly TestMerkleTree Tree = new([.. Enumerable.Range(0, MaxSize).Select(static i => new[] { (byte)i })]);

	// App. C.1.1.
	[Test]
	public async Task TellsSubtreesFromOtherIntervals()
	{
		IEnumerable<string> lines = Subtrees(MaxSize).Select(static subtree => $"[{subtree.Start}, {subtree.End}){Format(Tree.Hash(subtree.Start, subtree.End))}");

		await Assert.That(HashLines(lines)).IsEqualTo("b82806ad4265bb151c1119c0f4db437bb4d1a1f887b3a7fba1cd4ebf552e3e81");
	}

	// App. C.1.2.
	[Test]
	public async Task EvaluatesInclusionProofs()
	{
		List<InclusionProofVector> vectors = [];

		foreach ((int start, int end) in Subtrees(MaxSize))
		{
			byte[] subtreeHash = Tree.Hash(start, end);

			for (int index = start; index < end; ++index)
			{
				vectors.Add(new InclusionProofVector((ulong)index, (ulong)start, (ulong)end, Tree.Hash(index, index + 1), subtreeHash, Tree.InclusionProof(index, start, end)));
			}
		}

		IEnumerable<string> lines = vectors.Select(static vector => $"{vector.Index} [{vector.Start}, {vector.End}){Format(vector.Proof)}");

		using (Assert.Multiple())
		{
			await Assert.That(HashLines(lines)).IsEqualTo("ac2a8f989e44d99e399db448050ff5f19757df53cfb716aa81015d3955d8163f");
			await Assert.That(vectors.Where(static vector => !Passes(vector))).IsEmpty();
		}
	}

	// App. C.1.3.
	[Test]
	public async Task VerifiesConsistencyProofs()
	{
		List<ConsistencyProofVector> vectors = [];

		for (int size = 0; size <= MaxSize; ++size)
		{
			byte[] treeHash = Tree.Hash(0, size);

			foreach ((int start, int end) in Subtrees(size))
			{
				vectors.Add(new ConsistencyProofVector((ulong)start, (ulong)end, (ulong)size, Tree.Hash(start, end), treeHash, Tree.ConsistencyProof(start, end, size)));
			}
		}

		IEnumerable<string> lines = vectors.Select(static vector => $"[{vector.Start}, {vector.End}) {vector.TreeSize}{Format(vector.Proof)}");

		using (Assert.Multiple())
		{
			await Assert.That(HashLines(lines)).IsEqualTo("10fa99b37bf9bf9ffa26b412fbd98bd75363256d0b75d61bc4538b9c9c5a0a74");
			await Assert.That(vectors.Where(static vector => !Passes(vector))).IsEmpty();
		}
	}

	// App. C.1.4.
	[Test]
	public async Task CoversIntervals()
	{
		IEnumerable<string> lines = from interval in Intervals(MaxSize) let cover = MerkleTree.Cover((ulong)interval.Start, (ulong)interval.End) select $"[{cover.LeftStart}, {cover.Middle}) [{cover.Middle}, {interval.End})";

		await Assert.That(HashLines(lines)).IsEqualTo("7fd9c8b926e9d2b5cf831560e8ce295a5ef97ad5c5ede4ea0dea28a8c8fc8bb0");
	}

	// App. C.2.1, and after it the upper half of all indices, an empty interval, and one that ends before it starts.
	[Test]
	[Arguments(0UL, (1UL << 47) + 1, true)]
	[Arguments(0UL, (1UL << 48) - 1, true)]
	[Arguments(0UL, (1UL << 62) + 1, true)]
	[Arguments(0UL, (1UL << 63) - 1, true)]
	[Arguments(0UL, (1UL << 63) + 1, true)]
	[Arguments(0UL, ulong.MaxValue, true)]
	[Arguments(1UL << 46, (1UL << 47) + 1, false)]
	[Arguments(1UL << 46, (1UL << 48) - 1, false)]
	[Arguments(1UL << 61, (1UL << 62) + 1, false)]
	[Arguments(1UL << 61, (1UL << 63) - 1, false)]
	[Arguments(1UL << 62, (1UL << 63) + 1, false)]
	[Arguments(1UL << 62, ulong.MaxValue, false)]
	[Arguments(1UL << 63, ulong.MaxValue, true)]
	[Arguments(ulong.MaxValue, ulong.MaxValue, true)]
	[Arguments(ulong.MaxValue, 0UL, false)]
	public async Task TellsLargeSubtreesFromOtherIntervals(ulong start, ulong end, bool valid)
	{
		await Assert.That(MerkleTree.IsValidSubtree(start, end)).IsEqualTo(valid);
	}

	// App. C.2.2.
	[Test]
	[MethodDataSource(nameof(LargeInclusionProofs))]
	public async Task EvaluatesLargeInclusionProofs(InclusionProofVector vector)
	{
		await Assert.That(Passes(vector)).IsTrue();
	}

	// App. C.2.3.
	[Test]
	[MethodDataSource(nameof(LargeConsistencyProofs))]
	public async Task VerifiesLargeConsistencyProofs(ConsistencyProofVector vector)
	{
		await Assert.That(Passes(vector)).IsTrue();
	}

	// App. C.2.4, and after it an interval up to the largest end, and one that ends before it starts.
	[Test]
	[Arguments(0UL, 0x800000000000UL, 0UL, 0x400000000000UL)]
	[Arguments(0x500000000000UL, 0xD00000000000UL, 0x400000000000UL, 0x800000000000UL)]
	[Arguments(0x7FFFFFFFFFFFUL, 0x800000000001UL, 0x7FFFFFFFFFFFUL, 0x800000000000UL)]
	[Arguments(0xFFFFFFFFFFFEUL, 0xFFFFFFFFFFFFUL, 0xFFFFFFFFFFFEUL, 0xFFFFFFFFFFFFUL)]
	[Arguments(0xFFFFFFFFFFFFUL, 0xFFFFFFFFFFFFUL, 0xFFFFFFFFFFFFUL, 0xFFFFFFFFFFFFUL)]
	[Arguments(0UL, 0x4000000000000000UL, 0UL, 0x2000000000000000UL)]
	[Arguments(0x2800000000000000UL, 0x6800000000000000UL, 0x2000000000000000UL, 0x4000000000000000UL)]
	[Arguments(0x3FFFFFFFFFFFFFFFUL, 0x4000000000000001UL, 0x3FFFFFFFFFFFFFFFUL, 0x4000000000000000UL)]
	[Arguments(0x7FFFFFFFFFFFFFFEUL, 0x7FFFFFFFFFFFFFFFUL, 0x7FFFFFFFFFFFFFFEUL, 0x7FFFFFFFFFFFFFFFUL)]
	[Arguments(0x7FFFFFFFFFFFFFFFUL, 0x7FFFFFFFFFFFFFFFUL, 0x7FFFFFFFFFFFFFFFUL, 0x7FFFFFFFFFFFFFFFUL)]
	[Arguments(0UL, 0x8000000000000000UL, 0UL, 0x4000000000000000UL)]
	[Arguments(0x5000000000000000UL, 0xD000000000000000UL, 0x4000000000000000UL, 0x8000000000000000UL)]
	[Arguments(0x7FFFFFFFFFFFFFFFUL, 0x8000000000000001UL, 0x7FFFFFFFFFFFFFFFUL, 0x8000000000000000UL)]
	[Arguments(0xFFFFFFFFFFFFFFFEUL, 0xFFFFFFFFFFFFFFFFUL, 0xFFFFFFFFFFFFFFFEUL, 0xFFFFFFFFFFFFFFFFUL)]
	[Arguments(0xFFFFFFFFFFFFFFFFUL, 0xFFFFFFFFFFFFFFFFUL, 0xFFFFFFFFFFFFFFFFUL, 0xFFFFFFFFFFFFFFFFUL)]
	[Arguments(1UL, ulong.MaxValue, 0UL, 1UL << 63)]
	[Arguments(8UL, 4UL, 8UL, 4UL)]
	public async Task CoversLargeIntervals(ulong start, ulong end, ulong leftStart, ulong middle)
	{
		await Assert.That(MerkleTree.Cover(start, end)).IsEqualTo((leftStart, middle));
	}

	// Each proof has the hashes that the evaluation would take, so that only the checks of the interval and of the index refuse it (Sec. 4.3.2, step 1).
	[Test]
	public async Task RefusesEntriesThatTheSubtreeDoesNotHave()
	{
		InclusionProofVector[] vectors =
		[
			new(3, 4, 8, Tree.Hash(7, 8), Tree.Hash(4, 8), Tree.InclusionProof(7, 4, 8)),
			new(8, 4, 8, Tree.Hash(4, 5), Tree.Hash(4, 8), Tree.InclusionProof(4, 4, 8)),
			new(1, 1, 3, Tree.Hash(1, 2), Tree.Hash(1, 3), Tree.InclusionProof(1, 1, 3)),

			// The last index of the empty subtree wraps to 2^64-1.
			new(0, 0, 0, Tree.Hash(0, 1), Tree.Hash(0, 0), new byte[64 * HashSize])
		];

		await Assert.That(vectors.Where(static vector => Evaluate(vector) is not null)).IsEmpty();
	}

	// Each proof gives both hashes, so that only the checks of the interval and of the size of the tree refuse it (Sec. 4.4.3, steps 1 and 9).
	[Test]
	public async Task RefusesSubtreesThatTheTreeDoesNotHave()
	{
		byte[] hash = Tree.Hash(0, 4);

		ConsistencyProofVector[] vectors =
		[
			new(0, 4, 3, hash, hash, []),
			new(4, 8, 4, hash, hash, []),
			new(1UL << 63, 0, 4, hash, hash, []),

			// A tree of eight entries does not have the hash of its first four.
			new(0, 4, 8, hash, hash, []),

			// Not aligned: the hash and the proof are those of [0, 3).
			new(1, 3, 4, Tree.Hash(0, 3), hash, Tree.ConsistencyProof(0, 3, 4))
		];

		await Assert.That(vectors.Where(Verify)).IsEmpty();
	}

	// The first and the last entry before the largest end: the first has a sibling on its right at every level, and the last one on its left for every bit that is set in its index within the subtree (App. B.1).
	[Test]
	[Arguments(0UL, 0UL, 64, false)]
	[Arguments(0UL, ulong.MaxValue - 1, 63, true)]
	[Arguments(1UL << 63, 1UL << 63, 63, false)]
	[Arguments(1UL << 63, ulong.MaxValue - 1, 62, true)]
	public async Task EvaluatesInclusionProofsUpToTheLargestEnd(ulong start, ulong index, int siblings, bool onTheLeft)
	{
		byte[] entryHash = Tree.Hash(0, 1);
		byte[] proof = CreateDeterministicSource(siblings * HashSize);

		await Assert.That(Passes(new InclusionProofVector(index, start, ulong.MaxValue, entryHash, HashUp(entryHash, proof, onTheLeft), proof))).IsTrue();
	}

	// The same for subtrees at the left and at the right edge of the largest tree.
	[Test]
	[Arguments(0UL, 1UL, 64, false)]
	[Arguments(0UL, 1UL << 63, 1, false)]
	[Arguments(0UL, ulong.MaxValue, 0, false)]
	[Arguments(1UL << 63, ulong.MaxValue, 1, true)]
	[Arguments(ulong.MaxValue - 1, ulong.MaxValue, 63, true)]
	public async Task VerifiesConsistencyProofsOfTheLargestTree(ulong start, ulong end, int siblings, bool onTheLeft)
	{
		byte[] subtreeHash = Tree.Hash(0, 1);
		byte[] proof = CreateDeterministicSource(siblings * HashSize);

		await Assert.That(Passes(new ConsistencyProofVector(start, end, ulong.MaxValue, subtreeHash, HashUp(subtreeHash, proof, onTheLeft), proof))).IsTrue();
	}

	[Test]
	public async Task CheckingProofsAllocatesNothingBeyondHashing()
	{
		// For a single-entry subtree, both proofs hash one node per sibling.
		InclusionProofVector inclusion = LargeInclusionProofs().Last();
		ConsistencyProofVector consistency = LargeConsistencyProofs().Last(static vector => vector.End - vector.Start is 1);
		int nodes = (inclusion.Proof.Length + consistency.Proof.Length) / HashSize;
		long hashing = nodes * X509TestUtils.MeasureSha256Allocation(stackalloc byte[1 + 2 * HashSize]);

		Span<byte> subtreeHash = stackalloc byte[HashSize];
		bool valid = Check(inclusion, consistency, subtreeHash);
		long before = GC.GetAllocatedBytesForCurrentThread();
		valid &= Check(inclusion, consistency, subtreeHash);
		long allocated = GC.GetAllocatedBytesForCurrentThread() - before;

		using (Assert.Multiple())
		{
			await Assert.That(allocated).IsEqualTo(hashing);
			await Assert.That(valid).IsTrue();
		}

		static bool Check(InclusionProofVector inclusion, ConsistencyProofVector consistency, Span<byte> subtreeHash)
		{
			return MerkleTree.TryEvaluateInclusionProof(inclusion.Index, inclusion.EntryHash, inclusion.Start, inclusion.End, inclusion.Proof, subtreeHash) && Verify(consistency);
		}
	}

	// The files that App. C.2.2 and C.2.3 cite are texts, which name these as the same vectors in machine-readable form:
	// large_inclusion_proofs.json and large_consistency_proofs.json of the demo of the IETF PLANTS WG, github.com/ietf-plants-wg/merkle-tree-certs, tag draft-ietf-plants-merkle-tree-certs-09 (commit f99228887d21c084b004465ef4c6cabbf6c4b968).
	public static IEnumerable<InclusionProofVector> LargeInclusionProofs()
	{
		return ReadVectors("mtc-large-inclusion-proofs.json", MerkleTreeJsonContext.Default.InclusionProofVectorArray);
	}

	public static IEnumerable<ConsistencyProofVector> LargeConsistencyProofs()
	{
		return ReadVectors("mtc-large-consistency-proofs.json", MerkleTreeJsonContext.Default.ConsistencyProofVectorArray);
	}

	private static T[] ReadVectors<T>(string file, JsonTypeInfo<T[]> typeInfo)
	{
		return JsonSerializer.Deserialize(ReadResource(file), typeInfo) ?? throw new JsonException($"{file} is empty.");
	}

	// The intervals in a tree of size entries, in the order of App. C.1.
	private static IEnumerable<(int Start, int End)> Intervals(int size)
	{
		return from end in Enumerable.Range(0, size + 1) from start in Enumerable.Range(0, end + 1) select (start, end);
	}

	private static IEnumerable<(int Start, int End)> Subtrees(int size)
	{
		return Intervals(size).Where(static interval => MerkleTree.IsValidSubtree((ulong)interval.Start, (ulong)interval.End));
	}

	private static string HashLines(IEnumerable<string> lines)
	{
		using IncrementalHash hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);

		foreach (string line in lines)
		{
			hash.AppendData(Encoding.ASCII.GetBytes(line + '\n'));
		}

		return Convert.ToHexStringLower(hash.GetHashAndReset());
	}

	// Each hash after a space.
	private static string Format(byte[] hashes)
	{
		return string.Concat(hashes.Chunk(HashSize).Select(static hash => $" {Convert.ToHexStringLower(hash)}"));
	}

	// The hash of the root over a node whose siblings, from the node up, are all on the left or all on the right.
	private static byte[] HashUp(byte[] hash, byte[] siblings, bool onTheLeft)
	{
		return siblings.Chunk(HashSize).Aggregate(hash, (node, sibling) => SHA256.HashData(onTheLeft ? [0x01, .. sibling, .. node] : [0x01, .. node, .. sibling]));
	}

	// App. C.1.2, steps 2 to 4: the proof evaluates to the hash of the subtree, and does not evaluate once it is cut short or extended.
	// With a bit changed in it or in the hash of the entry, it does not give the hash of the subtree.
	private static bool Passes(InclusionProofVector vector)
	{
		return EvaluatesToSubtreeHash(vector)
			&& Resized(vector.Proof).All(proof => Evaluate(vector with { Proof = proof }) is null)
			&& !Changed(vector.Proof).Any(proof => EvaluatesToSubtreeHash(vector with { Proof = proof }))
			&& !EvaluatesToSubtreeHash(vector with { EntryHash = Flip(vector.EntryHash, 0) });
	}

	// App. C.1.3, steps 2 to 6: the proof verifies, and does not once it is cut short or extended, or a bit changes in it or in one of the hashes.
	// The hash of the tree does not matter to an empty subtree.
	private static bool Passes(ConsistencyProofVector vector)
	{
		return Verify(vector)
			&& !Resized(vector.Proof).Concat(Changed(vector.Proof)).Any(proof => Verify(vector with { Proof = proof }))
			&& !Verify(vector with { SubtreeHash = Flip(vector.SubtreeHash, 0) })
			&& (vector.Start == vector.End || !Verify(vector with { TreeHash = Flip(vector.TreeHash, 0) }));
	}

	// The proof without its last byte, without its last hash and without any, if it has one, and with a byte more and a hash more.
	private static IEnumerable<byte[]> Resized(byte[] proof)
	{
		return ((int[])[-1, -HashSize, -proof.Length, 1, HashSize]).Where(delta => delta is not 0 && proof.Length + delta >= 0).Select(delta => Resize(proof, delta));
	}

	// The proof with a bit changed in each of its hashes in turn.
	private static IEnumerable<byte[]> Changed(byte[] proof)
	{
		return Enumerable.Range(0, proof.Length / HashSize).Select(i => Flip(proof, i * HashSize));
	}

	private static bool EvaluatesToSubtreeHash(InclusionProofVector vector)
	{
		return Evaluate(vector) is { } hash && hash.SequenceEqual(vector.SubtreeHash);
	}

	// Null if the proof does not evaluate.
	private static byte[]? Evaluate(InclusionProofVector vector)
	{
		byte[] hash = new byte[HashSize];
		return MerkleTree.TryEvaluateInclusionProof(vector.Index, vector.EntryHash, vector.Start, vector.End, vector.Proof, hash) ? hash : null;
	}

	private static bool Verify(ConsistencyProofVector vector)
	{
		return MerkleTree.VerifyConsistencyProof(vector.Start, vector.End, vector.SubtreeHash, vector.TreeSize, vector.TreeHash, vector.Proof);
	}

	public sealed record InclusionProofVector(ulong Index, ulong Start, ulong End, byte[] EntryHash, byte[] SubtreeHash, byte[] Proof)
	{
		public override string ToString()
		{
			return $"0x{Index:X} in [0x{Start:X}, 0x{End:X})";
		}
	}

	public sealed record ConsistencyProofVector(ulong Start, ulong End, ulong TreeSize, byte[] SubtreeHash, byte[] TreeHash, byte[] Proof)
	{
		public override string ToString()
		{
			return $"[0x{Start:X}, 0x{End:X}) in 0x{TreeSize:X}";
		}
	}

	[JsonSourceGenerationOptions(NumberHandling = JsonNumberHandling.AllowReadingFromString)]
	[JsonSerializable(typeof(InclusionProofVector[]))]
	[JsonSerializable(typeof(ConsistencyProofVector[]))]
	private sealed partial class MerkleTreeJsonContext : JsonSerializerContext;
}
