using CryptoBase.Abstractions.Signatures;
using CryptoBase.X509;
using System.Security.Cryptography;
using static CryptoBase.Tests.TestUtils;
using static CryptoBase.Tests.X509.TestPki;
using static CryptoBase.Tests.X509.X509TestUtils;

namespace CryptoBase.Tests.X509;

// How a relying party learns the landmarks of the logs of a Merkle Tree CA, and verifies the certificates that are proven in their subtrees: draft-ietf-plants-merkle-tree-certs-09, Secs. 6.4.1, 7.2 and 7.4.
// Unless a test says otherwise, the CA is 32473.1, whose signature alone is required, and its log 1 has 20 entries and the landmarks of Landmarks, with a checkpoint of 16 entries for all of them.
internal sealed class MerkleTreeLandmarksTest
{
	private const string All = "[0, 4) [4, 5) [4, 8) [8, 13) [13, 14) [14, 15) [15, 16), up to landmark 4";
	private const string UpToSecond = "[0, 4) [4, 5) [4, 8) [8, 13), up to landmark 2";

	private static readonly CertificateAlgorithmPolicy Default = CertificateAlgorithmPolicy.Default;
	private static readonly TrustAnchorId AuthorityId = TrustAnchorId.Parse("32473.1");

	// Landmark n expires on day n.
	// Its subtrees are [0, 4) and [4, 5) for landmark 1, [4, 8) and [8, 13) for landmark 2, as in Fig. 10 of the draft, [13, 14) alone for landmark 3, and [14, 15) and [15, 16) for landmark 4.
	private static readonly MerkleTreeLandmark[] Landmarks = [new(0, 0, DateTimeOffset.UnixEpoch), new(1, 5, Day(1)), new(2, 13, Day(2)), new(3, 14, Day(3)), new(4, 16, Day(4))];

	// Sec. 6.4.1, with trees of at most 2^48-1 entries (Sec. 5.2).
	[Test]
	[Arguments(0UL, 1UL, 0L, "treeSize")]
	[Arguments(0UL, 0UL, 1L, "expiration")]
	[Arguments(1UL, 0UL, 1L, "treeSize")]
	[Arguments(1UL, 1UL << 48, 1L, "treeSize")]
	[Arguments(3UL, 2UL, 1L, "treeSize")]
	[Arguments(1UL, 1UL, -1L, "expiration")]
	public async Task RefusesALandmarkThatNoLogHas(ulong number, ulong treeSize, long expiration, string parameterName)
	{
		await Assert.That(() => new MerkleTreeLandmark(number, treeSize, DateTimeOffset.FromUnixTimeSeconds(expiration))).ThrowsExactly<ArgumentOutOfRangeException>().WithParameterName(parameterName);
	}

	// Sec. 4.5.1: the first two are those of Figs. 10 and 9 of the draft; the last one is the right half of a tree of 2^48 entries without its last entry.
	// An update can have each of them.
	[Test]
	[Arguments(5UL, 13UL, "[4, 8) [8, 13)")]
	[Arguments(7UL, 9UL, "[7, 8) [8, 9)")]
	[Arguments(13UL, 14UL, "[13, 14)")]
	[Arguments(0UL, 1UL, "[0, 1)")]
	[Arguments(1UL << 47, (1UL << 48) - 1, "[140737488355328, 211106232532992) [211106232532992, 281474976710655)")]
	public async Task GetsTheSubtreesOfALandmark(ulong previousSize, ulong size, string expected)
	{
		MerkleTreeLandmark previous = previousSize is 0 ? Landmarks[0] : new MerkleTreeLandmark(1, previousSize, Day(1));
		IEnumerable<string> subtrees = new MerkleTreeLandmark(previous.Number + 1, size, Day(1)).GetSubtrees(previous).Select(static interval => new MerkleTreeSubtree(interval.Start, interval.End, new byte[32], [])).Select(static subtree => $"[{subtree.Start}, {subtree.End})");

		await Assert.That(string.Join(' ', subtrees)).IsEqualTo(expected);
	}

	[Test]
	public async Task GetsNoSubtreeOfLandmark0()
	{
		await Assert.That(Landmarks[0].GetSubtrees(Landmarks[0])).IsEmpty();
	}

	// What does not come after landmark 2, of 13 entries, which expires on day 2.
	[Test]
	[Arguments("the same number", 2UL, 14UL, 2.0)]
	[Arguments("the number before", 1UL, 14UL, 2.0)]
	[Arguments("the number after the next", 4UL, 15UL, 2.0)]
	[Arguments("the same size", 3UL, 13UL, 2.0)]
	[Arguments("a smaller size", 3UL, 12UL, 2.0)]
	[Arguments("an earlier expiration", 3UL, 14UL, 1.9)]
	public async Task RefusesLandmarksThatDoNotFollowOneAnother(string @case, ulong number, ulong treeSize, double day)
	{
		MerkleTreeLandmark landmark = new(number, treeSize, Day(day));

		using (Assert.Multiple())
		{
			await Assert.That(() => landmark.GetSubtrees(Landmarks[2])).ThrowsExactly<ArgumentException>().WithParameterName("previous").Because(@case);
			await Assert.That(() => CreateUpdate([Landmarks[2], landmark])).ThrowsExactly<ArgumentException>().WithParameterName("landmarks").Because(@case);
		}
	}

	public static IEnumerable<Func<(string Case, Func<object> Create, string ParameterName)>> MalformedValues()
	{
		MerkleTreeCheckpointSignature signature = new(AuthorityId, 0, []);
		MerkleTreeSubtree subtree = new(4, 8, new byte[32], []);

		yield return static () => ("a root hash of 31 bytes", static () => new MerkleTreeCheckpoint(16, new byte[31]), "rootHash");
		yield return static () => ("a root hash of 33 bytes", static () => new MerkleTreeCheckpoint(16, new byte[33]), "rootHash");
		yield return static () => ("an empty subtree", static () => new MerkleTreeSubtree(4, 4, new byte[32], []), "end");
		yield return static () => ("a subtree that ends before it starts", static () => new MerkleTreeSubtree(8, 4, new byte[32], []), "end");
		yield return static () => ("an interval that is no subtree", static () => new MerkleTreeSubtree(5, 8, new byte[32], []), "end");
		yield return static () => ("a subtree of more entries than a log has", static () => new MerkleTreeSubtree(0, 1UL << 48, new byte[32], []), "end");
		yield return static () => ("a hash of 31 bytes", static () => new MerkleTreeSubtree(4, 8, new byte[31], []), "hash");
		yield return static () => ("a subtree consistency proof of 33 bytes", static () => new MerkleTreeSubtree(4, 8, new byte[32], new byte[33]), "consistencyProof");
		yield return static () => ("a consistency proof of 31 bytes", static () => new MerkleTreeCheckpointSignature(AuthorityId, 0, [], new MerkleTreeCheckpoint(16, new byte[32]), new byte[31]), "consistencyProof");
		yield return static () => ("no landmark", static () => CreateUpdate([]), "landmarks");
		yield return static () => ("null among the landmarks", static () => CreateUpdate([.. Landmarks, null!]), "landmarks");
		yield return static () => ("a checkpoint before the last landmark", static () => CreateUpdate(Landmarks, size: 15), "checkpoint");
		yield return static () => ("null among the signatures", static () => CreateUpdate(Landmarks, signatures: [null!]), "signatures");
		yield return () => ("two signatures of one cosigner", () => CreateUpdate(Landmarks, signatures: [signature, new MerkleTreeCheckpointSignature(TrustAnchorId.Parse("32473.1"), 1, [])]), "signatures");
		yield return static () => ("a later checkpoint that is smaller", static () => CreateUpdate(Landmarks, signatures: [new MerkleTreeCheckpointSignature(AuthorityId, 0, [], new MerkleTreeCheckpoint(15, new byte[32]), [])]), "signatures");
		yield return static () => ("null among the subtrees", static () => CreateUpdate(Landmarks, subtrees: [null!]), "subtrees");
		yield return () => ("a subtree twice", () => CreateUpdate(Landmarks, subtrees: [subtree, new MerkleTreeSubtree(4, 8, new byte[32], new byte[32])]), "subtrees");
	}

	[Test]
	[MethodDataSource(nameof(MalformedValues))]
	public async Task RefusesMalformedValues(string @case, Func<object> create, string parameterName)
	{
		await Assert.That(create).ThrowsExactly<ArgumentException>().WithParameterName(parameterName).Because(@case);
	}

	[Test]
	public async Task RefusesArgumentsThatAreNullOrOutOfRange()
	{
		MerkleTreeCheckpoint checkpoint = new(16, new byte[32]);

		using (Assert.Multiple())
		{
			await Assert.That(static () => Landmarks[1].GetSubtrees(null!)).ThrowsExactly<ArgumentNullException>().WithParameterName("previous");
			await Assert.That(static () => new MerkleTreeCheckpoint(0, new byte[32])).ThrowsExactly<ArgumentOutOfRangeException>().WithParameterName("treeSize");
			await Assert.That(static () => new MerkleTreeCheckpoint(1UL << 48, new byte[32])).ThrowsExactly<ArgumentOutOfRangeException>().WithParameterName("treeSize");
			await Assert.That(static () => new MerkleTreeCheckpointSignature(null!, 0, [])).ThrowsExactly<ArgumentNullException>().WithParameterName("cosignerId");
			await Assert.That(static () => new MerkleTreeCheckpointSignature(AuthorityId, 0, [], null!, [])).ThrowsExactly<ArgumentNullException>().WithParameterName("laterCheckpoint");
			await Assert.That(() => new MerkleTreeLandmarkUpdate(null!, 1, Landmarks, checkpoint, [], [])).ThrowsExactly<ArgumentNullException>().WithParameterName("authorityId");
			await Assert.That(() => new MerkleTreeLandmarkUpdate(AuthorityId, 0, Landmarks, checkpoint, [], [])).ThrowsExactly<ArgumentOutOfRangeException>().WithParameterName("logNumber");
			await Assert.That(() => new MerkleTreeLandmarkUpdate(AuthorityId, 65536, Landmarks, checkpoint, [], [])).ThrowsExactly<ArgumentOutOfRangeException>().WithParameterName("logNumber");
			await Assert.That(() => new MerkleTreeLandmarkUpdate(AuthorityId, 1, null!, checkpoint, [], [])).ThrowsExactly<ArgumentNullException>().WithParameterName("landmarks");
			await Assert.That(static () => new MerkleTreeLandmarkUpdate(AuthorityId, 1, Landmarks, null!, [], [])).ThrowsExactly<ArgumentNullException>().WithParameterName("checkpoint");
			await Assert.That(() => new MerkleTreeLandmarkUpdate(AuthorityId, 1, Landmarks, checkpoint, null!, [])).ThrowsExactly<ArgumentNullException>().WithParameterName("signatures");
			await Assert.That(() => new MerkleTreeLandmarkUpdate(AuthorityId, 1, Landmarks, checkpoint, [], null!)).ThrowsExactly<ArgumentNullException>().WithParameterName("subtrees");
		}
	}

	// Otherwise the caller could change what a validator has verified.
	[Test]
	public async Task CopiesWhatItIsGiven()
	{
		byte[] hash = CreateDeterministicSource(32);
		byte[] proof = CreateDeterministicSource(64);
		byte[] signature = CreateDeterministicSource(70);
		MerkleTreeCheckpoint checkpoint = new(20, hash);
		MerkleTreeSubtree subtree = new(4, 8, hash, proof);
		MerkleTreeCheckpointSignature checkpointSignature = new(AuthorityId, 1, signature, checkpoint, proof);
		List<MerkleTreeLandmark> landmarks = [.. Landmarks];
		List<MerkleTreeCheckpointSignature> signatures = [checkpointSignature];
		List<MerkleTreeSubtree> subtrees = [subtree];
		MerkleTreeLandmarkUpdate update = new(AuthorityId, 1, landmarks, checkpoint, signatures, subtrees);

		Array.Clear(hash);
		Array.Clear(proof);
		Array.Clear(signature);
		landmarks.Clear();
		signatures.Clear();
		subtrees.Clear();

		using (Assert.Multiple())
		{
			await AssertBytesEqual(checkpoint.RootHash, CreateDeterministicSource(32));
			await AssertBytesEqual(subtree.Hash, CreateDeterministicSource(32));
			await AssertBytesEqual(subtree.ConsistencyProof, CreateDeterministicSource(64));
			await AssertBytesEqual(checkpointSignature.Signature, CreateDeterministicSource(70));
			await AssertBytesEqual(checkpointSignature.ConsistencyProof, CreateDeterministicSource(64));
			await Assert.That(update.Landmarks).IsEquivalentTo(Landmarks, CollectionOrdering.Matching);
			await Assert.That(update.Signatures.Single()).IsSameReferenceAs(checkpointSignature);
			await Assert.That(update.Subtrees.Single()).IsSameReferenceAs(subtree);
			await Assert.That(KeepsItsStore(update.Landmarks) && KeepsItsStore(update.Signatures) && KeepsItsStore(update.Subtrees)).IsTrue();
		}
	}

	// An update from one landmark to another on a day, after one on day 0 from landmark 0 to the latest known one, if that is not 0.
	[Test]
	[Arguments("all landmarks", 0, 0, 4, 0.0, All)]
	[Arguments("all landmarks, of which some have expired", 0, 0, 4, 2.5, "[13, 14) [14, 15) [15, 16), up to landmark 4")]
	[Arguments("all landmarks, which have expired", 0, 0, 4, 4.5, "")]
	[Arguments("those after an expired one", 0, 2, 4, 2.5, "[13, 14) [14, 15) [15, 16), up to landmark 4")]
	[Arguments("all landmarks again, and more", 2, 0, 4, 0.0, All)]
	[Arguments("a known one again, and more", 2, 1, 4, 0.0, All)]
	[Arguments("those after the latest known one", 2, 2, 4, 0.0, All)]
	[Arguments("those after the latest known one, which has expired", 2, 2, 4, 2.5, "[13, 14) [14, 15) [15, 16), up to landmark 4")]
	[Arguments("those after a later one, which has expired", 2, 3, 4, 3.5, "[14, 15) [15, 16), up to landmark 4")]
	[Arguments("those after landmark 0, which never is active, by a clock that shows the time of its expiration", 2, 0, 4, -20454.0, All)]
	[Arguments("nothing new", 2, 0, 2, 0.0, UpToSecond)]
	[Arguments("nothing new, but a landmark has expired", 2, 1, 2, 1.5, "[4, 8) [8, 13), up to landmark 2")]
	[Arguments("the latest known one alone", 2, 2, 2, 0.0, UpToSecond)]
	[Arguments("landmark 0 alone, as of a log without another one", 0, 0, 0, 0.0, "")]
	public async Task LearnsTheActiveLandmarksAfterTheKnownOnes(string @case, int known, int first, int last, double day, string expected)
	{
		using TestMerkleTreeAuthority ca = new();
		TestMerkleTreeLog log = new(ca, size: 20);
		MerkleTreeLandmarks landmarks = Learn(ca, log, known);
		string before = Describe(landmarks, log, Day(0));

		string? after = Update(landmarks, ca, log, log.CreateUpdate(Landmarks[first..(last + 1)], 16, ca), Day(day));

		using (Assert.Multiple())
		{
			await Assert.That(after).IsEqualTo(expected).Because(@case);
			await Assert.That(Describe(landmarks, log, Day(0))).IsEqualTo(before).Because(@case);
		}
	}

	// The same expirations in another time zone, that of landmark 0 too.
	[Test]
	public async Task ComparesExpirationsAsInstants()
	{
		using TestMerkleTreeAuthority ca = new();
		TestMerkleTreeLog log = new(ca, size: 20);
		MerkleTreeLandmark[] elsewhere = [.. Landmarks.Select(static landmark => new MerkleTreeLandmark(landmark.Number, landmark.TreeSize, landmark.Expiration.ToOffset(TimeSpan.FromHours(8))))];

		await Assert.That(Update(Learn(ca, log, 2), ca, log, log.CreateUpdate(elsewhere, 16, ca), Day(0))).IsEqualTo(All);
	}

	[Test]
	[Arguments("starts with one that is active", 0, 1, 4, 0.0, "The update starts with landmark 1, whose subtrees are missing")]
	[Arguments("starts with one that is active for the last time", 0, 1, 4, 1.0, "The update starts with landmark 1, whose subtrees are missing")]
	[Arguments("is one that is active alone", 0, 1, 1, 0.0, "The update starts with landmark 1, whose subtrees are missing")]
	[Arguments("leaves out one after the latest known one", 2, 3, 4, 0.0, "The update starts with landmark 3, whose subtrees are missing")]
	[Arguments("leaves out one after the latest known one, which has expired", 2, 3, 4, 2.5, "The update starts with landmark 3, whose subtrees are missing")]
	[Arguments("goes back", 2, 0, 1, 0.0, "The update ends with landmark 1, but landmark 2 of the log is known.")]
	[Arguments("goes back, and all have expired", 2, 0, 1, 2.5, "The update ends with landmark 1, but landmark 2 of the log is known.")]
	public async Task RefusesLandmarksThatDoNotFollowTheKnownOnes(string @case, int known, int first, int last, double day, string problem)
	{
		using TestMerkleTreeAuthority ca = new();
		TestMerkleTreeLog log = new(ca, size: 20);

		await AssertRefuses(Learn(ca, log, known), ca, log, log.CreateUpdate(Landmarks[first..(last + 1)], 16, ca), Day(day), problem, @case);
	}

	// Updates whose evidence is complete, and which contradict landmarks 0 to 2, known with a checkpoint of 16 entries.
	public static IEnumerable<Func<(string Case, double Day, Func<TestMerkleTreeAuthority, TestMerkleTreeLog, MerkleTreeLandmarkUpdate> Create, string Problem)>> Contradictions()
	{
		yield return static () => ("another size of a known landmark", 0, static (ca, log) => log.CreateUpdate([Landmarks[0], new MerkleTreeLandmark(1, 6, Day(1)), .. Landmarks[2..]], 16, ca), "Landmark 1 of the update has a tree of 6 entries");
		yield return static () => ("another expiration of the latest known landmark", 0, static (ca, log) => log.CreateUpdate([.. Landmarks[..2], new MerkleTreeLandmark(2, 13, Day(2).AddSeconds(1)), .. Landmarks[3..]], 16, ca), "Landmark 2 of the update has a tree of 13 entries and expires at 2026-01-03 00:00:01Z, but the one that is known has a tree of 13 entries and expires at 2026-01-03 00:00:00Z.");
		yield return static () => ("another size of the latest known landmark, which has expired", 2.5, static (ca, log) => log.CreateUpdate([new MerkleTreeLandmark(2, 12, Day(2)), .. Landmarks[3..]], 16, ca), "Landmark 2 of the update has a tree of 12 entries");
		yield return static () => ("a later landmark of the same size", 2.5, static (ca, log) => log.CreateUpdate([new MerkleTreeLandmark(3, 13, Day(2.2)), Landmarks[4]], 16, ca), "Landmark 3 of the update has a tree that is too small to come after that of landmark 2, which is known, or expires before it.");
		yield return static () => ("a later landmark whose tree has no entry for the one between", 2.5, static (ca, log) => log.CreateUpdate([new MerkleTreeLandmark(4, 14, Day(2.2)), new MerkleTreeLandmark(5, 16, Day(5))], 16, ca), "Landmark 4 of the update has a tree that is too small to come after that of landmark 2, which is known, or expires before it.");
		yield return static () => ("a later landmark that expires earlier", 2.5, static (ca, log) => log.CreateUpdate([new MerkleTreeLandmark(3, 14, Day(1.9)), Landmarks[4]], 16, ca), "Landmark 3 of the update has a tree that is too small to come after that of landmark 2, which is known, or expires before it.");
		yield return static () => ("another root hash of the last checkpoint", 0, static (ca, _) => Fork(ca).CreateUpdate(Landmarks, 16, ca), "The checkpoint of 16 entries has another root hash");
		yield return static () => ("another root hash of the last checkpoint, and nothing new", 0, static (ca, _) => Fork(ca).CreateUpdate(Landmarks[..3], 16, ca), "The checkpoint of 16 entries has another root hash");
		yield return static () => ("another hash of a known subtree", 0, static (ca, _) => Fork(ca).CreateUpdate(Landmarks, 20, ca), "The subtree [4, 5) of the update has another hash");
		yield return static () => ("another hash of a known subtree, and nothing new", 0, static (ca, _) => Fork(ca).CreateUpdate(Landmarks[1..3], 20, ca), "The subtree [4, 8) of the update has another hash");
	}

	[Test]
	[MethodDataSource(nameof(Contradictions))]
	public async Task RefusesWhatContradictsTheKnownLandmarks(string @case, double day, Func<TestMerkleTreeAuthority, TestMerkleTreeLog, MerkleTreeLandmarkUpdate> create, string problem)
	{
		using TestMerkleTreeAuthority ca = new();
		TestMerkleTreeLog log = new(ca, size: 20);

		await AssertRefuses(Learn(ca, log, 2), ca, log, create(ca, log), Day(day), problem, @case);
	}

	// The group of the latest landmark stands for every active one before it (Sec. 8.2.1), also for one that had expired before the validator learned those after it, but is active for a clock that is set back.
	[Test]
	[Arguments(0)]
	[Arguments(1)]
	public async Task NamesNoGroupWithAnActiveLandmarkThatIsNotKnown(int first)
	{
		using TestMerkleTreeAuthority ca = new();
		TestMerkleTreeLog log = new(ca, size: 20);
		MerkleTreeLandmarks landmarks = Apply(MerkleTreeLandmarks.Empty, ca, log.CreateUpdate(Landmarks[first..4], 16, ca), Day(1.5));
		const string known = "[4, 8) [8, 13) [13, 14)";

		using (Assert.Multiple())
		{
			await Assert.That(Describe(landmarks, log, Day(0.5))).IsEqualTo(known);
			await Assert.That(Describe(landmarks, log, Day(1))).IsEqualTo(known);
			await Assert.That(Describe(landmarks, log, Day(1).AddTicks(1))).IsEqualTo($"{known}, up to landmark 3");
		}
	}

	// A clock that was ahead has made the validator drop landmark 1, which an update brings again if it goes back that far, and landmark 1 may not have changed since.
	[Test]
	public async Task LearnsLandmarksAgainThatAreActiveAgain()
	{
		using TestMerkleTreeAuthority ca = new();
		TestMerkleTreeLog log = new(ca, size: 20);
		MerkleTreeLandmarks landmarks = Apply(MerkleTreeLandmarks.Empty, ca, log.CreateUpdate(Landmarks[..4], 16, ca), Day(1.5));
		MerkleTreeLandmarkUpdate prolonged = log.CreateUpdate([Landmarks[0], new MerkleTreeLandmark(1, 5, Day(1.8)), .. Landmarks[2..]], 16, ca);

		using (Assert.Multiple())
		{
			await Assert.That(Update(landmarks, ca, log, log.CreateUpdate(Landmarks, 16, ca), Day(0.5))).IsEqualTo(All);
			await Assert.That(Update(landmarks, ca, log, log.CreateUpdate(Landmarks[2..], 16, ca), Day(0.5))).IsEqualTo("[4, 8) [8, 13) [13, 14) [14, 15) [15, 16)");
			await AssertRefuses(landmarks, ca, log, log.CreateUpdate(Landmarks[1..], 16, ca), Day(0.5), "The update starts with landmark 1, whose subtrees are missing");
			await AssertRefuses(landmarks, ca, log, prolonged, Day(1.6), "Landmark 1 of the update has a tree of 5 entries and expires at 2026-01-02 19:12:00Z, but the one that is known has a tree of 5 entries and expires at 2026-01-02 00:00:00Z.");
		}
	}

	// Active up to and including its expiration.
	[Test]
	public async Task TrustsTheSubtreesOfALandmarkUntilItExpires()
	{
		using TestMerkleTreeAuthority ca = new();
		TestMerkleTreeLog log = new(ca, size: 20);
		MerkleTreeLandmarks landmarks = Learn(ca, log, 4);

		using (Assert.Multiple())
		{
			await Assert.That(Describe(landmarks, log, Day(1))).IsEqualTo(All);
			await Assert.That(Describe(landmarks, log, Day(1).AddTicks(1))).IsEqualTo("[4, 8) [8, 13) [13, 14) [14, 15) [15, 16), up to landmark 4");
			await Assert.That(Describe(landmarks, log, Day(4))).IsEqualTo("[14, 15) [15, 16), up to landmark 4");
			await Assert.That(Describe(landmarks, log, Day(4).AddTicks(1))).IsEqualTo("");
		}
	}

	// An update without anything new needs no evidence, and changes nothing: its checkpoint proves nothing, so that it is not held against a later one, and a clock that is ahead costs no landmark.
	[Test]
	public async Task NeedsNoEvidenceWithoutANewLandmarkAndChangesNothing()
	{
		using TestMerkleTreeAuthority ca = new();
		TestMerkleTreeLog log = new(ca, size: 20);
		MerkleTreeLandmarks landmarks = Learn(ca, log, 2);

		using (Assert.Multiple())
		{
			await Assert.That(Apply(landmarks, ca, CreateUpdate(Landmarks[..3], size: 20), Day(0))).IsSameReferenceAs(landmarks);
			await Assert.That(Apply(landmarks, ca, CreateUpdate(Landmarks, size: 20), Day(5))).IsSameReferenceAs(landmarks);
			await Assert.That(Apply(MerkleTreeLandmarks.Empty, ca, CreateUpdate(Landmarks), Day(5))).IsSameReferenceAs(MerkleTreeLandmarks.Empty);
		}
	}

	// The reference checkpoint of an update may be smaller than an earlier one (Sec. 7.4), which is then still the one that is known.
	[Test]
	public async Task HoldsACheckpointAgainstTheLargestOneThatWasVerified()
	{
		using TestMerkleTreeAuthority ca = new();
		TestMerkleTreeLog log = new(ca, size: 20);
		MerkleTreeLandmarks larger = Apply(Learn(ca, log, 2), ca, log.CreateUpdate(Landmarks[..4], 20, ca), Day(0));
		MerkleTreeLandmarks smaller = Apply(larger, ca, log.CreateUpdate(Landmarks, 16, ca), Day(0));

		using (Assert.Multiple())
		{
			await Assert.That(Describe(smaller, log, Day(0))).IsEqualTo(All);

			foreach (MerkleTreeLandmarks landmarks in (MerkleTreeLandmarks[])[larger, smaller])
			{
				await AssertRefuses(landmarks, ca, log, CreateUpdate(Landmarks, size: 20), Day(0), "The checkpoint of 20 entries has another root hash than the one of that size that is known.");
			}
		}
	}

	// The subtrees that an update has, whose landmarks are all new and active, and what comes of it.
	public static IEnumerable<Func<(string Case, Func<TestMerkleTreeLog, IEnumerable<MerkleTreeSubtree>> Create, string Expected)>> Subtrees()
	{
		yield return static () => ("those of the landmarks in another order", static log => log.CreateSubtrees(Landmarks, 16).Reverse(), All);
		yield return static () => ("one more, which has a wrong hash", static log => [.. log.CreateSubtrees(Landmarks, 16), new MerkleTreeSubtree(0, 8, new byte[32], [])], All);
		yield return static () => ("none", static _ => [], "The update lacks the subtree [0, 4) of landmark 1.");
		yield return static () => ("not the left one of a landmark", static log => Replace(log, 4, 8), "The update lacks the subtree [4, 8) of landmark 2.");
		yield return static () => ("not the right one of a landmark", static log => Replace(log, 8, 13), "The update lacks the subtree [8, 13) of landmark 2.");
		yield return static () => ("not the only one of a landmark", static log => Replace(log, 13, 14), "The update lacks the subtree [13, 14) of landmark 3.");
		yield return static () => ("a larger one in place of one", static log => Replace(log, 4, 8, log.CreateSubtree(0, 8, 16)), "The update lacks the subtree [4, 8) of landmark 2.");
		yield return static () => ("one with another hash", static log => Replace(log, 8, 13, new MerkleTreeSubtree(8, 13, Flip(log.Tree.Hash(8, 13), 31), log.Tree.ConsistencyProof(8, 13, 16))), "The consistency proof of the subtree [8, 13) of landmark 2 does not verify");
		yield return static () => ("one with another hash in its proof", static log => Replace(log, 8, 13, new MerkleTreeSubtree(8, 13, log.Tree.Hash(8, 13), Flip(log.Tree.ConsistencyProof(8, 13, 16), 0))), "The consistency proof of the subtree [8, 13) of landmark 2 does not verify");
		yield return static () => ("one that is proven against another checkpoint", static log => Replace(log, 15, 16, log.CreateSubtree(15, 16, 20)), "The consistency proof of the subtree [15, 16) of landmark 4 does not verify");

		static IEnumerable<MerkleTreeSubtree> Replace(TestMerkleTreeLog log, ulong start, ulong end, params MerkleTreeSubtree[] others)
		{
			return log.CreateSubtrees(Landmarks, 16).Where(subtree => (subtree.Start, subtree.End) != (start, end)).Concat(others);
		}
	}

	[Test]
	[MethodDataSource(nameof(Subtrees))]
	public async Task RequiresTheSubtreesOfTheNewLandmarks(string @case, Func<TestMerkleTreeLog, IEnumerable<MerkleTreeSubtree>> create, string expected)
	{
		using TestMerkleTreeAuthority ca = new();
		TestMerkleTreeLog log = new(ca, size: 20);
		MerkleTreeLandmarkUpdate update = new(AuthorityId, 1, Landmarks, log.CreateCheckpoint(16), [log.SignCheckpoint(ca, 16)], create(log));

		await Assert.That(Update(MerkleTreeLandmarks.Empty, ca, log, update, Day(0))).Contains(expected).Because(@case);
	}

	// Those of landmarks that are known or have expired are not needed.
	[Test]
	public async Task RequiresNoSubtreeOfAnotherLandmark()
	{
		using TestMerkleTreeAuthority ca = new();
		TestMerkleTreeLog log = new(ca, size: 20);
		MerkleTreeLandmarkUpdate update = new(AuthorityId, 1, Landmarks, log.CreateCheckpoint(16), [log.SignCheckpoint(ca, 16)], log.CreateSubtrees(Landmarks[2..], 16));

		using (Assert.Multiple())
		{
			await Assert.That(Update(Learn(ca, log, 2), ca, log, update, Day(0))).IsEqualTo(All);
			await Assert.That(Update(MerkleTreeLandmarks.Empty, ca, log, update, Day(2.5))).IsEqualTo("[13, 14) [14, 15) [15, 16), up to landmark 4");
		}
	}

	// The signature that an update has for the checkpoint of 16 entries, and what comes of it.
	public static IEnumerable<Func<(string Case, Func<TestMerkleTreeAuthority, TestMerkleTreeLog, MerkleTreeCheckpointSignature> Sign, string Expected)>> Signatures()
	{
		const string unsigned = "The checkpoint of 16 entries, or a later one that a consistency proof ties to it, has no valid signature of the CA.";

		yield return static () => ("one of the checkpoint", static (ca, log) => log.SignCheckpoint(ca, 16), All);
		yield return static () => ("one of the checkpoint with a timestamp", static (ca, log) => log.SignCheckpoint(ca, 16, 1767225600), All);
		yield return static () => ("one of a later checkpoint", static (ca, log) => log.SignCheckpoint(ca, 16, signedSize: 20), All);
		yield return static () => ("one of a later checkpoint with a timestamp", static (ca, log) => log.SignCheckpoint(ca, 16, 1767225600, 20), All);
		yield return static () => ("one of the checkpoint, given as a later one", static (ca, log) => log.SignCheckpoint(ca, 16, signedSize: 16), All);
		yield return static () => ("one with another timestamp", static (ca, log) => new MerkleTreeCheckpointSignature(ca.Id, 2, ca.Sign(log.Id, 1, 0, 16, log.Tree.Hash(0, 16))), unsigned);
		yield return static () => ("one whose timestamp is left out", static (ca, log) => new MerkleTreeCheckpointSignature(ca.Id, 0, ca.Sign(log.Id, 1, 0, 16, log.Tree.Hash(0, 16))), unsigned);
		yield return static () => ("one of an earlier checkpoint", static (ca, log) => log.SignCheckpoint(ca, 14), unsigned);
		yield return static () => ("one of a later checkpoint, given as one of the checkpoint", static (ca, log) => log.SignCheckpoint(ca, 20), unsigned);
		yield return static () => ("one of the checkpoint, given as one of a later one", static (ca, log) => new MerkleTreeCheckpointSignature(ca.Id, 0, ca.Sign(log.Id, 0, 0, 16, log.Tree.Hash(0, 16)), log.CreateCheckpoint(20), log.Tree.ConsistencyProof(0, 16, 20)), unsigned);
		yield return static () => ("one of a later checkpoint with the proof of another one", static (ca, log) => new MerkleTreeCheckpointSignature(ca.Id, 0, ca.Sign(log.Id, 0, 0, 20, log.Tree.Hash(0, 20)), log.CreateCheckpoint(20), log.Tree.ConsistencyProof(0, 8, 20)), unsigned);
		yield return static () => ("one of a later checkpoint of another view of the log", static (ca, _) => Fork(ca).SignCheckpoint(ca, 16, signedSize: 20), unsigned);
		yield return static () => ("one of a subtree that is no checkpoint", static (ca, log) => new MerkleTreeCheckpointSignature(ca.Id, 0, ca.Sign(log.Id, 0, 8, 16, log.Tree.Hash(8, 16))), unsigned);
		yield return static () => ("one of a checkpoint of another log", static (ca, log) => new MerkleTreeCheckpointSignature(ca.Id, 0, ca.Sign(TrustAnchorId.Parse("32473.1.0.2"), 0, 0, 16, log.Tree.Hash(0, 16))), unsigned);
		yield return static () => ("one of a checkpoint of a log of another CA", static (ca, log) => new MerkleTreeCheckpointSignature(ca.Id, 0, ca.Sign(TrustAnchorId.Parse("32473.2.0.1"), 0, 0, 16, log.Tree.Hash(0, 16))), unsigned);
		yield return static () => ("one under the ID of another cosigner", static (ca, log) => new MerkleTreeCheckpointSignature(TrustAnchorId.Parse("32473.2"), 0, ca.Sign(log.Id, 0, 0, 16, log.Tree.Hash(0, 16))), unsigned);
		yield return static () => ("one with another key", static (_, log) => Sign(new TestMerkleTreeAuthority(), log), unsigned);

		static MerkleTreeCheckpointSignature Sign(TestMerkleTreeAuthority other, TestMerkleTreeLog log)
		{
			using (other)
			{
				return log.SignCheckpoint(other, 16);
			}
		}
	}

	[Test]
	[MethodDataSource(nameof(Signatures))]
	public async Task RequiresASignatureOfTheCheckpointOrOfALaterOne(string @case, Func<TestMerkleTreeAuthority, TestMerkleTreeLog, MerkleTreeCheckpointSignature> sign, string expected)
	{
		using TestMerkleTreeAuthority ca = new();
		TestMerkleTreeLog log = new(ca, size: 20);
		MerkleTreeLandmarkUpdate update = new(AuthorityId, 1, Landmarks, log.CreateCheckpoint(16), [sign(ca, log)], log.CreateSubtrees(Landmarks, 16));

		await Assert.That(Update(MerkleTreeLandmarks.Empty, ca, log, update, Day(0))).IsEqualTo(expected).Because(@case);
	}

	// Two operators other than that of the CA are required, of A, with two cosigners, and B; every cosigner may have signed another checkpoint.
	[Test]
	public async Task RequiresTheCosignersOfThePolicy()
	{
		using TestMerkleTreeAuthority ca = new();
		using TestMerkleTreeCosigner a1 = new("32473.21", "A");
		using TestMerkleTreeCosigner a2 = new("32473.22", "A", SignatureAlgorithm.Ed25519);
		using TestMerkleTreeCosigner b = new("32473.23", "B");
		using TestMerkleTreeCosigner unknown = new("32473.24", "C");
		TestMerkleTreeLog log = new(ca, size: 20);
		MerkleTreeIssuer issuer = ca.CreateIssuer(ca.Trust(2, a1, a2, b), a1, a2, b);
		CertificateAlgorithmPolicy onlyEcdsa = new() { SignatureAlgorithms = [SignatureAlgorithm.EcdsaSha256] };
		CertificateAlgorithmPolicy onlyEd25519 = new() { SignatureAlgorithms = [SignatureAlgorithm.Ed25519] };
		MerkleTreeCheckpointSignature byCa = log.SignCheckpoint(ca, 16);
		MerkleTreeCheckpointSignature byA1 = log.SignCheckpoint(a1, 16, 1767225600);
		MerkleTreeCheckpointSignature byA2 = log.SignCheckpoint(a2, 16);
		MerkleTreeCheckpointSignature byB = log.SignCheckpoint(b, 16, 1767225600, 20);
		MerkleTreeCheckpointSignature byUnknown = log.SignCheckpoint(unknown, 16);
		MerkleTreeCheckpointSignature invalid = new(b.Id, 0, byA1.Signature.Span);

		(string Case, MerkleTreeCheckpointSignature[] Signatures, CertificateAlgorithmPolicy Policy, string Expected)[] cases =
		[
			("the CA, A and B", [byCa, byA1, byB], Default, All),
			("the CA, A and B, and an unknown cosigner", [byUnknown, byB, byA2, byCa], Default, All),
			("the CA, A and B, under a policy that refuses another cosigner of A", [byCa, byA1, byB], onlyEcdsa, All),
			("nobody", [], Default, "has no valid signature of the CA."),
			("A and B", [byA1, byA2, byB], Default, "has no valid signature of the CA."),
			("the CA and A, and an unknown cosigner", [byCa, byA1, byA2, byUnknown], Default, "has valid signatures of cosigners of only 1 of the 2 other operators"),
			("the CA and A, and an invalid one of B", [byCa, byA1, invalid], Default, "has valid signatures of cosigners of only 1 of the 2 other operators"),
			("the CA, A and B, under a policy that refuses that of A", [byCa, byA2, byB], onlyEcdsa, "has valid signatures of cosigners of only 1 of the 2 other operators"),
			("the CA, A and B, under a policy that refuses that of the CA", [byCa, byA2, byB], onlyEd25519, "The CA 32473.1 signs with EcdsaSha256, which the policy refuses.")
		];

		using (Assert.Multiple())
		{
			foreach ((string @case, MerkleTreeCheckpointSignature[] signatures, CertificateAlgorithmPolicy policy, string expected) in cases)
			{
				MerkleTreeLandmarkUpdate update = new(AuthorityId, 1, Landmarks, log.CreateCheckpoint(16), signatures, log.CreateSubtrees(Landmarks, 16));

				await Assert.That(Update(MerkleTreeLandmarks.Empty, issuer, log, update, Day(0), policy)).Contains(expected).Because(@case);
			}
		}
	}

	// Sec. 7.5: nothing that is proven in such a log is accepted.
	[Test]
	public async Task RefusesALogOfWhichEverythingIsRevoked()
	{
		using TestMerkleTreeAuthority ca = new();
		TestMerkleTreeLog log = new(ca, size: 20);
		MerkleTreeLandmarkUpdate update = log.CreateUpdate(Landmarks, 16, ca);

		using (Assert.Multiple())
		{
			await Assert.That(Update(MerkleTreeLandmarks.Empty, Revoke(MerkleTreeSerialNumberRange.FromLog(1)), log, update, Day(0))).IsEqualTo("Every serial number of log 1 of the CA 32473.1 is revoked.");
			await Assert.That(Update(MerkleTreeLandmarks.Empty, Revoke(MerkleTreeSerialNumberRange.FromLog(1, 1)), log, update, Day(0))).IsEqualTo(All);
		}

		MerkleTreeIssuer Revoke(MerkleTreeSerialNumberRange range)
		{
			return ca.CreateIssuer(new MerkleTreeAuthority(ca.Id, ca.PublicKeyInfo, ca.Algorithm, MerkleTreeCosignerPolicy.AuthorityOnly) { RevokedSerialNumbers = [range] });
		}
	}

	// The ID of the CA has 30 bytes, which leaves two for the 0 and the number of a log, and so too few for log 128.
	[Test]
	public async Task RefusesALogWhoseIdWouldBeTooLong()
	{
		using TestMerkleTreeAuthority ca = new(string.Join('.', Enumerable.Repeat("127", 30)));
		TestMerkleTreeLog log = new(ca, 127, 20);
		MerkleTreeLandmarkUpdate update = log.CreateUpdate(Landmarks, 16, ca);
		MerkleTreeLandmarkUpdate other = new(ca.Id, 128, Landmarks, update.Checkpoint, update.Signatures, update.Subtrees);

		using (Assert.Multiple())
		{
			await Assert.That(Apply(MerkleTreeLandmarks.Empty, ca, update, Day(0)).GetLatest(ca.Id, Day(0))).IsEquivalentTo([(127, 4UL)]);
			await Assert.That(Update(MerkleTreeLandmarks.Empty, ca, log, other, Day(0))).Contains("The ID of log 128").And.Contains("would be longer than 32 bytes.");
		}
	}

	// Whatever the log to which an update adds landmarks, all logs of its CA lose the subtrees of those that have expired, so that a clock that is set back does not make more than the bound active; of the landmarks, they keep the newest one, which an update may not contradict nor go back behind.
	[Test]
	public async Task KeepsOfExpiredLandmarksOnlyTheNewestOfEachLogAndNotItsSubtrees()
	{
		using TestMerkleTreeAuthority ca = new();
		TestMerkleTreeLog log = new(ca, size: 20);
		TestMerkleTreeLog other = new(ca, 2, 20);

		MerkleTreeLandmarks some = Apply(Learn(ca, log, 4), ca, other.CreateUpdate(Landmarks[..4], 16, ca), Day(2.5));
		MerkleTreeLandmarks none = Apply(some, ca, other.CreateUpdate([Landmarks[3], new MerkleTreeLandmark(4, 16, Day(6))], 16, ca), Day(5));

		using (Assert.Multiple())
		{
			await Assert.That(Describe(some, log, Day(0))).IsEqualTo("[13, 14) [14, 15) [15, 16)");
			await Assert.That(some.GetLatest(ca.Id, Day(2.5))).IsEquivalentTo([(1, 4UL), (2, 3UL)], CollectionOrdering.Matching);
			await Assert.That(none.GetLatest(ca.Id, Day(3.5))).IsEquivalentTo([(2, 4UL)]);
			await AssertRefuses(none, ca, log, log.CreateUpdate(Landmarks[..4], 16, ca), Day(5), "The update ends with landmark 3, but landmark 4 of the log is known.");
			await AssertRefuses(none, ca, log, log.CreateUpdate(Landmarks[4..], 16, ca), Day(4), "The update starts with landmark 4, whose subtrees are missing");
			await Assert.That(Describe(none, log, Day(0))).IsEmpty();
			await Assert.That(Update(none, ca, log, log.CreateUpdate(Landmarks, 16, ca), Day(0))).IsEqualTo(All);
		}
	}

	// Sec. 7.4: the newest landmarks beyond the bound are left out, whichever log of the CA they are of and however many updates bring them, until older ones expire.
	// They were never verified, so that an update may still end before the last of them.
	[Test]
	public async Task BoundsTheActiveLandmarksOfAnAuthority()
	{
		using TestMerkleTreeAuthority ca = new();
		using TestMerkleTreeAuthority other = new("32473.2");

		MerkleTreeLandmarks landmarks = Apply(MerkleTreeLandmarks.Empty, ca, CreateLongUpdate(ca, 1, CreateLandmarks(0, 2000, 1)), Day(0));
		landmarks = Apply(landmarks, ca, CreateLongUpdate(ca, 2, CreateLandmarks(0, 100, 2)), Day(0));
		landmarks = Apply(landmarks, ca, CreateLongUpdate(ca, 3, CreateLandmarks(0, 100, 2)), Day(0));
		landmarks = Apply(landmarks, other, CreateLongUpdate(other, 1, CreateLandmarks(0, 2049, 2)), Day(0));
		landmarks = Apply(landmarks, other, CreateLongUpdate(other, 1, CreateLandmarks(2048, 2049, 2)), Day(0));
		MerkleTreeLandmarks later = Apply(landmarks, ca, CreateLongUpdate(ca, 2, CreateLandmarks(0, 3000, 2)), Day(1.5));

		// The four landmarks of this log have seven subtrees.
		MerkleTreeLandmarks withPairs = Apply(Learn(ca, new TestMerkleTreeLog(ca, 4, 20), 4), ca, CreateLongUpdate(ca, 1, CreateLandmarks(0, 2049, 2)), Day(0));

		using (Assert.Multiple())
		{
			await Assert.That(landmarks.GetLatest(ca.Id, Day(0))).IsEquivalentTo([(1, 2000UL), (2, 48UL)], CollectionOrdering.Matching);
			await Assert.That(landmarks.GetLatest(other.Id, Day(0))).IsEquivalentTo([(1, 2048UL)]);
			await Assert.That(landmarks.TryGetSubtree(ca.Id, 2, 47, 48, Day(0), out _)).IsTrue();
			await Assert.That(landmarks.TryGetSubtree(ca.Id, 2, 48, 49, Day(0), out _)).IsFalse();
			await Assert.That(Apply(landmarks, ca, CreateLongUpdate(ca, 2, CreateLandmarks(0, 60, 2)), Day(0))).IsSameReferenceAs(landmarks);
			await Assert.That(later.GetLatest(ca.Id, Day(1.5))).IsEquivalentTo([(2, 2048UL)]);
			await Assert.That(later.GetLatest(ca.Id, Day(0))).IsEquivalentTo([(2, 2048UL)]);
			await Assert.That(later.TryGetSubtree(ca.Id, 1, 1999, 2000, Day(0), out _)).IsFalse();
			await Assert.That(withPairs.GetLatest(ca.Id, Day(0))).IsEquivalentTo([(1, 2044UL), (4, 4UL)], CollectionOrdering.Matching);
		}
	}

	// On day 1.5 landmarks 4 to 2051 are active, which are as many as the bound, and on day 0, to which the clock is set back, those before them as well, so that the last three are left out.
	// The log goes on from landmark 2051 nevertheless (Sec. 6.4.1).
	[Test]
	public async Task RemembersTheNewestLandmarkThatIsLeftOut()
	{
		using TestMerkleTreeAuthority ca = new();
		MerkleTreeLandmark[] all = [.. CreateLandmarks(0, 3, 1), .. CreateLandmarks(4, 2050, 2), .. CreateLandmarks(2051, 2051, 3)];
		MerkleTreeLandmarks before = Apply(MerkleTreeLandmarks.Empty, ca, CreateLongUpdate(ca, 1, all), Day(1.5));
		MerkleTreeLandmarks landmarks = Apply(before, ca, CreateLongUpdate(ca, 1, all), Day(0));

		(string Case, double Day, MerkleTreeLandmark[] Landmarks, string Problem)[] refused =
		[
			("goes back", 0, all[..2051], "The update ends with landmark 2050, but landmark 2051 of the log is known."),
			("another expiration of the newest one", 1.5, [.. all[2048..2051], .. CreateLandmarks(2051, 2051, 4)], "Landmark 2051 of the update has a tree of 2051 entries and expires at 2026-01-05 00:00:00Z, but the one that is known has a tree of 2051 entries and expires at 2026-01-04 00:00:00Z."),
			("a later one that expires earlier", 2.7, [.. CreateLandmarks(2052, 2052, 2.5), .. CreateLandmarks(2053, 2053, 4)], "Landmark 2052 of the update has a tree that is too small to come after that of landmark 2051, which is known, or expires before it."),
			("one that is left out, and expires before a trusted one", 1.5, [.. CreateLandmarks(2050, 2050, 1.2), all[2051]], "Landmark 2050 of the update has a tree that is too small to come after that of landmark 4, which is known, or expires before it.")
		];

		using (Assert.Multiple())
		{
			await Assert.That(before.GetLatest(ca.Id, Day(1.5))).IsEquivalentTo([(1, 2051UL)]);
			await Assert.That(landmarks.GetLatest(ca.Id, Day(0))).IsEquivalentTo([(1, 2048UL)]);
			await Assert.That(landmarks.TryGetSubtree(ca.Id, 1, 2048, 2049, Day(0), out _)).IsFalse();

			foreach ((string @case, double day, MerkleTreeLandmark[] given, string expected) in refused)
			{
				landmarks.TryUpdate(ca.CreateIssuer(ca.Trust()), CreateLongUpdate(ca, 1, given), Day(day), Default, out _, out string? problem);
				await Assert.That(problem).IsEqualTo(expected).Because(@case);
			}

			await Assert.That(Apply(landmarks, ca, CreateLongUpdate(ca, 1, all[2048..]), Day(1.5)).GetLatest(ca.Id, Day(1.5))).IsEquivalentTo([(1, 2051UL)]);
		}
	}

	// A log of more than 2^47 entries that has a landmark for each of them, which are as many as it can have; the proof of the last entry is a vector of App. C.2.3 of the draft.
	[Test]
	public async Task TakesTheGreatestNumbers()
	{
		using TestMerkleTreeAuthority ca = new();
		MerkleTreeTest.ConsistencyProofVector vector = MerkleTreeTest.LargeConsistencyProofs().Single(static vector => vector is { Start: 0xffffff000fff, TreeSize: 0xffffff001000 });
		MerkleTreeCheckpoint checkpoint = new(vector.TreeSize, vector.TreeHash);
		MerkleTreeCheckpointSignature signature = new(ca.Id, ulong.MaxValue, ca.Sign(TrustAnchorId.Parse("32473.1.0.1"), ulong.MaxValue, 0, vector.TreeSize, vector.TreeHash));
		MerkleTreeLandmark[] last = [new(vector.Start, vector.Start, Day(1)), new(vector.End, vector.End, DateTimeOffset.MaxValue)];

		MerkleTreeLandmarks landmarks = Apply(MerkleTreeLandmarks.Empty, ca, new MerkleTreeLandmarkUpdate(ca.Id, 1, last, checkpoint, [signature], [new MerkleTreeSubtree(vector.Start, vector.End, vector.SubtreeHash, vector.Proof)]), Day(1.5));

		using (Assert.Multiple())
		{
			await Assert.That(landmarks.TryGetSubtree(ca.Id, 1, vector.Start, vector.End, DateTimeOffset.MaxValue, out ReadOnlyMemory<byte> hash)).IsTrue();
			await AssertBytesEqual(hash, vector.SubtreeHash);
			await Assert.That(Apply(landmarks, ca, CreateUpdate(last, (1UL << 48) - 1), Day(1.5)).GetLatest(ca.Id, Day(1.5))).IsEquivalentTo([(1, vector.End)]);
		}
	}

	// What the group of the latest landmark says (Sec. 8.2.1): a certificate of any active landmark up to it is accepted.
	// The logs keep the rules of Sec. 6.4.1, and a validator gets the landmarks from any one to any later one, by a clock that may be set back.
	[Test]
	public async Task NamesAGroupIfEveryActiveLandmarkOfItIsTrusted()
	{
		const int size = 64;
		Random random = new(1);
		using TestMerkleTreeAuthority ca = new();
		TestMerkleTreeLog log = new(ca, size: size);
		MerkleTreeIssuer issuer = ca.CreateIssuer(ca.Trust());
		MerkleTreeCheckpoint checkpoint = log.CreateCheckpoint(size);
		MerkleTreeCheckpointSignature signature = log.SignCheckpoint(ca, size);
		List<string> wrong = [];

		for (int run = 0; run < 20; ++run)
		{
			List<MerkleTreeLandmark> sequence = [Landmarks[0]];
			int day = 0;

			for (int treeSize = random.Next(1, 8); treeSize <= size; treeSize += random.Next(1, 8))
			{
				day += random.Next(3);
				sequence.Add(new MerkleTreeLandmark((ulong)sequence.Count, (ulong)treeSize, Day(day)));
			}

			MerkleTreeSubtree[][] subtrees = [.. sequence.Skip(1).Select((landmark, i) => log.CreateSubtrees([sequence[i], landmark], size).ToArray())];
			MerkleTreeLandmarks landmarks = MerkleTreeLandmarks.Empty;
			SortedSet<int> known = [];
			int newest = 0;

			for (int step = 0; step < 60; ++step)
			{
				DateTimeOffset time = Day(random.Next(day + 2)).AddHours(random.Next(2) * 12);
				int first = random.Next(sequence.Count - 1);
				int last = random.Next(first, sequence.Count);
				int[] active = [.. Enumerable.Range(1, sequence.Count - 1).Where(number => time <= sequence[number].Expiration)];
				bool follows = last >= newest && (!active.Contains(first) || known.Contains(first));

				MerkleTreeLandmarkUpdate update = new(ca.Id, 1, sequence[first..(last + 1)], checkpoint, [signature], subtrees.SelectMany(static pair => pair));
				bool succeeds = landmarks.TryUpdate(issuer, update, time, Default, out MerkleTreeLandmarks? updated, out string? problem);
				landmarks = updated ?? landmarks;

				if (follows && active.Any(number => number > first && number <= last && !known.Contains(number)))
				{
					known.UnionWith(active.Where(number => number > first && number <= last));
					known.IntersectWith(active);
					newest = Math.Max(newest, known.Max);
				}

				string trusted = string.Join(' ', Enumerable.Range(1, sequence.Count - 1).Where(number => subtrees[number - 1].All(IsTrusted)));
				string expected = string.Join(' ', active.Where(known.Contains));
				string named = string.Join(' ', landmarks.GetLatest(ca.Id, time).Select(static latest => latest.LandmarkNumber));
				string group = active.Contains(known.Max) && active.TakeWhile(number => number <= known.Max).All(known.Contains) ? $"{known.Max}" : "";

				if (succeeds != follows || trusted != expected || named != group)
				{
					wrong.Add($"Run {run}, step {step}, {first} to {last} at {time:u}: trusted {trusted}, expected {expected}, named {named}, expected {group}, problem {problem}");
				}

				bool IsTrusted(MerkleTreeSubtree subtree)
				{
					return landmarks.TryGetSubtree(ca.Id, 1, subtree.Start, subtree.End, time, out ReadOnlyMemory<byte> hash) && hash.Span.SequenceEqual(subtree.Hash.Span);
				}
			}
		}

		await Assert.That(wrong).IsEmpty();
	}

	// Sec. 7.2, step 12: the hash of a trusted subtree decides alone, and the signatures of the proof only if the subtree is none.
	// The certificate is that of entry 5, proven in [4, 8), a subtree of landmark 2, which expires on day 2; the CA and two operators have to sign it otherwise.
	[Test]
	public async Task DecidesByTheHashOfATrustedSubtree()
	{
		using TestMerkleTreeAuthority ca = new();
		using TestMerkleTreeCosigner a = new("32473.21", "A");
		using TestMerkleTreeCosigner b = new("32473.22", "B");
		using TestMerkleTreeAuthority other = new("32473.2", key: ca.Key);
		TestMerkleTreeLog log = new(ca, size: 20);
		MerkleTreeLandmarks landmarks = Learn(ca, log, 2);
		MerkleTreeAuthority authority = new(ca.Id, ca.PublicKeyInfo, ca.Algorithm, ca.Trust(2, a, b).CosignerPolicy, ca.OperatorName) { RevokedSerialNumbers = [MerkleTreeSerialNumberRange.FromLog(1, 6, 6)] };
		MerkleTreeIssuer issuer = ca.CreateIssuer(authority, a, b);
		DateTimeOffset expiration = Day(2);
		DateTimeOffset expired = expiration.AddTicks(1);

		TestMerkleTreeProof proof = log.Prove(5, 4, 8);
		Certificate unsigned = log.Issue(5, 4, 8);
		Certificate signed = log.Issue(5, 4, 8, ca, a, b);
		Certificate withUnknownCosigners = Certificate.Decode(log.Assemble(5, proof.With(([0x1A], []), ([0x2A, 0x3A], new byte[64]))).Encode());
		Certificate withInvalidSignature = Certificate.Decode(log.Assemble(5, proof.With((ca.Id.Encoded.ToArray(), new byte[64]))).Encode());
		Certificate signedInAnotherView = Fork(ca).Issue(5, 4, 8, ca, a, b);
		const string notTrusted = "is not one of an active landmark that the validator knows, and has no valid signature of the CA.";

		(string Case, Certificate Certificate, DateTimeOffset Time, CertificateValidationError? Error, string Text)[] cases =
		[
			("no signature", unsigned, expiration, null, ""),
			("signatures of unknown cosigners", withUnknownCosigners, expiration, null, ""),
			("an invalid signature of the CA", withInvalidSignature, expiration, null, ""),
			("another hash, although it is signed", signedInAnotherView, expiration, CertificateValidationError.InvalidSignature, "does not lead to the hash with which the subtree [4, 8) of log 1 of {1} is trusted"),
			("a revoked serial number", log.Issue(6, 4, 8), expiration, CertificateValidationError.Revoked, "revoked"),
			("no signature in a subtree of no landmark", log.Issue(5, 4, 6), expiration, CertificateValidationError.InvalidSignature, notTrusted),
			("signatures in a subtree of no landmark", log.Issue(5, 4, 6, ca, a, b), expiration, null, ""),
			("no signature in the same subtree of another log", new TestMerkleTreeLog(ca, 2, 20).Issue(5, 4, 8), expiration, CertificateValidationError.InvalidSignature, notTrusted),
			("no signature, once the landmark has expired", unsigned, expired, CertificateValidationError.InvalidSignature, notTrusted),
			("signatures of unknown cosigners, once the landmark has expired", withUnknownCosigners, expired, CertificateValidationError.InvalidSignature, notTrusted),
			("signatures, once the landmark has expired", signed, expired, null, ""),
			("signatures for another hash, once the landmark has expired", signedInAnotherView, expired, null, "")
		];

		using (Assert.Multiple())
		{
			foreach ((string @case, Certificate certificate, DateTimeOffset time, CertificateValidationError? error, string text) in cases)
			{
				PathProblem? problem = issuer.CheckCertificate(certificate, landmarks, time, Default);

				await Assert.That(problem?.Error).IsEqualTo(error).Because(@case);
				await Assert.That(problem?.Text ?? "").Contains(text).Because(@case);
			}

			PathProblem? ofAnotherAuthority = other.CreateIssuer(other.Trust()).CheckCertificate(new TestMerkleTreeLog(other, size: 20).Issue(5, 4, 8), landmarks, expiration, Default);
			await Assert.That(ofAnotherAuthority?.Text).Contains(notTrusted);
		}
	}

	private static DateTimeOffset Day(double day)
	{
		return new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero).AddDays(day);
	}

	// A log of the same number with another entry 4, and so with another hash of every subtree that has it: another view of the log that the CA presents.
	private static TestMerkleTreeLog Fork(TestMerkleTreeAuthority ca)
	{
		TestMerkleTreeLog log = new(ca, size: 4);
		log.Add(LeafTemplate());
		log.Grow(20);
		return log;
	}

	// An update that no test applies, with hashes of nothing.
	private static MerkleTreeLandmarkUpdate CreateUpdate(IEnumerable<MerkleTreeLandmark> landmarks, ulong size = 16, IEnumerable<MerkleTreeCheckpointSignature>? signatures = null, IEnumerable<MerkleTreeSubtree>? subtrees = null)
	{
		return new MerkleTreeLandmarkUpdate(AuthorityId, 1, landmarks, new MerkleTreeCheckpoint(size, new byte[32]), signatures ?? [], subtrees ?? []);
	}

	// Landmarks of a log that has one for each of its entries, from one number to another, which expire on a day, but for landmark 0.
	private static MerkleTreeLandmark[] CreateLandmarks(int first, int last, double day)
	{
		return [.. Enumerable.Range(first, last - first + 1).Select(number => number is 0 ? Landmarks[0] : new MerkleTreeLandmark((ulong)number, (ulong)number, Day(day)))];
	}

	// An update of such a log, whose 4096 entries are all the same, so that every node of a height has the same hash; the subtree of a landmark is its entry alone.
	private static MerkleTreeLandmarkUpdate CreateLongUpdate(TestMerkleTreeAuthority ca, int logNumber, MerkleTreeLandmark[] landmarks)
	{
		const int height = 12;
		byte[] entry = SHA256.HashData([0x00]);
		byte[] node = entry;
		byte[] proof = [];

		for (int i = 0; i < height; ++i)
		{
			proof = [.. proof, .. node];
			node = SHA256.HashData([0x01, .. node, .. node]);
		}

		byte[] signature = ca.Sign(TrustAnchorId.Parse($"{ca.Id}.0.{logNumber}"), 0, 0, 1 << height, node);
		return new MerkleTreeLandmarkUpdate(ca.Id, logNumber, landmarks, new MerkleTreeCheckpoint(1 << height, node), [new MerkleTreeCheckpointSignature(ca.Id, 0, signature)], landmarks.Skip(1).Select(landmark => new MerkleTreeSubtree(landmark.TreeSize - 1, landmark.TreeSize, entry, proof)));
	}

	// What a validator knows of the log after an update on day 0 with the landmarks up to one, or nothing if that is landmark 0.
	private static MerkleTreeLandmarks Learn(TestMerkleTreeAuthority ca, TestMerkleTreeLog log, int latest)
	{
		return latest is 0 ? MerkleTreeLandmarks.Empty : Apply(MerkleTreeLandmarks.Empty, ca, log.CreateUpdate(Landmarks[..(latest + 1)], 16, ca), Day(0));
	}

	private static MerkleTreeLandmarks Apply(MerkleTreeLandmarks landmarks, TestMerkleTreeAuthority ca, MerkleTreeLandmarkUpdate update, DateTimeOffset time)
	{
		return landmarks.TryUpdate(ca.CreateIssuer(ca.Trust()), update, time, Default, out MerkleTreeLandmarks? updated, out string? problem) ? updated : throw new InvalidOperationException(problem);
	}

	private static string? Update(MerkleTreeLandmarks landmarks, TestMerkleTreeAuthority ca, TestMerkleTreeLog log, MerkleTreeLandmarkUpdate update, DateTimeOffset time)
	{
		return Update(landmarks, ca.CreateIssuer(ca.Trust()), log, update, time);
	}

	// What the validator knows of the log after the update, as Describe has it, or why it refuses the update.
	private static string? Update(MerkleTreeLandmarks landmarks, MerkleTreeIssuer issuer, TestMerkleTreeLog log, MerkleTreeLandmarkUpdate update, DateTimeOffset time, CertificateAlgorithmPolicy? policy = null)
	{
		return landmarks.TryUpdate(issuer, update, time, policy ?? Default, out MerkleTreeLandmarks? updated, out string? problem) ? Describe(updated, log, time) : problem;
	}

	private static async Task AssertRefuses(MerkleTreeLandmarks landmarks, TestMerkleTreeAuthority ca, TestMerkleTreeLog log, MerkleTreeLandmarkUpdate update, DateTimeOffset time, string problem, string? @case = null)
	{
		string before = Describe(landmarks, log, Day(0));

		await Assert.That(Update(landmarks, ca, log, update, time)).Contains(problem).Because(@case ?? problem);
		await Assert.That(Describe(landmarks, log, Day(0))).IsEqualTo(before).Because(@case ?? problem);
	}

	// The intervals of the log, empty ones too, that are trusted at the time, and the latest landmark that is active.
	private static string Describe(MerkleTreeLandmarks landmarks, TestMerkleTreeLog log, DateTimeOffset time)
	{
		List<string> subtrees = [];

		for (int start = 0; start <= log.Tree.Size; ++start)
		{
			for (int end = start; end <= log.Tree.Size; ++end)
			{
				if (landmarks.TryGetSubtree(AuthorityId, 1, (ulong)start, (ulong)end, time, out ReadOnlyMemory<byte> hash))
				{
					subtrees.Add(hash.Span.SequenceEqual(log.Tree.Hash(start, end)) ? $"[{start}, {end})" : $"[{start}, {end}) with another hash");
				}
			}
		}

		IEnumerable<string> latest = landmarks.GetLatest(AuthorityId, time).Where(static latest => latest.LogNumber is 1).Select(static latest => $"up to landmark {latest.LandmarkNumber}");
		return string.Join(", ", ((string[])[string.Join(' ', subtrees), .. latest]).Where(static part => part is not ""));
	}
}
