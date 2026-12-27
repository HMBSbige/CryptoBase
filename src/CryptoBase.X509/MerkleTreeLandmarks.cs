using System.Collections.Frozen;
using System.Collections.Immutable;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;

namespace CryptoBase.X509;

// The landmarks that a validator knows of the logs of its Merkle Tree CAs, with the hashes of their subtrees, which it has verified (draft-ietf-plants-merkle-tree-certs-09, Secs. 6.4.1 and 7.4).
// An instance is immutable, and an update makes another one, so that whoever holds one sees every log as of one moment.
internal sealed class MerkleTreeLandmarks
{
	// The bound on the active landmarks of a CA, over all of its logs, that Sec. 7.4 asks of a relying party; the newest beyond it are left out.
	// A CA whose certificates last 47 days and that makes a landmark an hour has about 1130.
	public const int MaxActiveLandmarks = 2048;

	// The logs of each CA by their numbers.
	private readonly ImmutableDictionary<TrustAnchorId, ImmutableSortedDictionary<int, KnownLog>> _logs;

	private MerkleTreeLandmarks(ImmutableDictionary<TrustAnchorId, ImmutableSortedDictionary<int, KnownLog>> logs)
	{
		_logs = logs;
	}

	public static MerkleTreeLandmarks Empty { get; } = new(ImmutableDictionary<TrustAnchorId, ImmutableSortedDictionary<int, KnownLog>>.Empty);

	// The hash of the subtree [start, end) of the log, if it is one of a landmark that is active at the time.
	public bool TryGetSubtree(TrustAnchorId authorityId, int logNumber, ulong start, ulong end, DateTimeOffset time, out ReadOnlyMemory<byte> hash)
	{
		if (GetLogs(authorityId).GetValueOrDefault(logNumber)?.Find(start, end) is { } subtree && subtree.Landmark.IsActive(time))
		{
			hash = subtree.Hash;
			return true;
		}

		hash = default;
		return false;
	}

	// The latest trusted landmark of each log of the CA, if it is active at the time and every landmark before it that is active too is trusted, in the order of the logs: the ID of its group stands for all of them (Sec. 8.2.1).
	public IReadOnlyList<(int LogNumber, ulong LandmarkNumber)> GetLatest(TrustAnchorId authorityId, DateTimeOffset time)
	{
		return [.. GetLogs(authorityId).Where(log => log.Value.HasAllActive(time)).Select(static log => (log.Key, log.Value.Landmarks[^1].Number))];
	}

	// Gives the landmarks once the update is applied, or the problem if its evidence does not verify or it does not follow the landmarks that the instance has.
	// The issuer is the CA of the update.
	public bool TryUpdate(MerkleTreeIssuer issuer, MerkleTreeLandmarkUpdate update, DateTimeOffset time, CertificateAlgorithmPolicy policy, [NotNullWhen(true)] out MerkleTreeLandmarks? landmarks, [NotNullWhen(false)] out string? problem)
	{
		landmarks = null;
		MerkleTreeAuthority authority = issuer.Authority;

		if (authority.IsLogRevoked(update.LogNumber))
		{
			problem = $"Every serial number of log {update.LogNumber} of the CA {authority.Id} is revoked.";
			return false;
		}

		if (issuer.CheckCosigners(policy) is { } cosignerProblem)
		{
			problem = string.Format(CultureInfo.InvariantCulture, cosignerProblem.Text, $"The CA {authority.Id}");
			return false;
		}

		if (authority.FindLogId(update.LogNumber) is not { } logId)
		{
			problem = $"The ID of log {update.LogNumber} of the CA {authority.Id} would be longer than {TrustAnchorId.MaxLength} bytes.";
			return false;
		}

		ImmutableSortedDictionary<int, KnownLog> logs = GetLogs(authority.Id);
		KnownLog? known = logs.GetValueOrDefault(update.LogNumber);

		if (known?.FindConflict(update) is { } conflict)
		{
			problem = conflict;
			return false;
		}

		MerkleTreeLandmark first = update.Landmarks[0];

		if (IsNew(first))
		{
			problem = $"The update starts with landmark {first.Number}, whose subtrees are missing, as it is active and the validator does not have them.";
			return false;
		}

		// The first landmark is trusted, or it has expired, as those before it have, so that every active one up to the last of the update is trusted or in the update.
		// They stay consecutive if the newest are left out.
		int capacity = MaxActiveLandmarks - logs.Sum(log => log.Value.Landmarks.Count(landmark => landmark.IsActive(time) && (log.Key != update.LogNumber || landmark.Number <= first.Number)));
		(MerkleTreeLandmark Landmark, MerkleTreeLandmark Previous)[] active = [.. update.Landmarks.Skip(1).Zip(update.Landmarks).Where(pair => pair.First.IsActive(time)).Take(capacity)];
		(MerkleTreeLandmark Landmark, MerkleTreeLandmark Previous)[] added = [.. active.Where(pair => IsNew(pair.Landmark))];

		if (added is [])
		{
			problem = null;
			landmarks = this;
			return true;
		}

		if (!TryVerify(issuer, logId, update, added, policy, out List<TrustedSubtree>? subtrees, out problem))
		{
			return false;
		}

		// Some of those that are added may come before the trusted ones, as they had been dropped by a clock that has been set back since, and then leave no room for the last of these.
		MerkleTreeLandmark latest = active[^1].Landmark;
		IEnumerable<TrustedSubtree> kept = known?.Subtrees.Where(subtree => subtree.Landmark.Number <= latest.Number) ?? [];
		MerkleTreeLandmark newest = known?.Newest.Number > latest.Number ? known.Newest : latest;
		MerkleTreeCheckpoint checkpoint = known?.Checkpoint.TreeSize > update.Checkpoint.TreeSize ? known.Checkpoint : update.Checkpoint;
		logs = logs.SetItem(update.LogNumber, new KnownLog([.. kept.Concat(subtrees).OrderBy(static subtree => subtree.Landmark.Number)], newest, checkpoint));

		// Whatever is trusted was active when the last of it was added, so that no clock makes more than the bound active.
		landmarks = new MerkleTreeLandmarks(_logs.SetItem(authority.Id, logs.ToImmutableSortedDictionary(static log => log.Key, log => log.Value.WithoutExpired(time))));
		return true;

		bool IsNew(MerkleTreeLandmark landmark)
		{
			return landmark.IsActive(time) && known?.Has(landmark.Number) is not true;
		}
	}

	private ImmutableSortedDictionary<int, KnownLog> GetLogs(TrustAnchorId authorityId)
	{
		return _logs.GetValueOrDefault(authorityId, ImmutableSortedDictionary<int, KnownLog>.Empty);
	}

	// Gives the subtrees of the landmarks, each of which comes with the one before it, or the problem if the evidence of the update does not make all of them trusted (Sec. 7.4).
	private static bool TryVerify(MerkleTreeIssuer issuer, TrustAnchorId logId, MerkleTreeLandmarkUpdate update, IEnumerable<(MerkleTreeLandmark Landmark, MerkleTreeLandmark Previous)> landmarks, CertificateAlgorithmPolicy policy, [NotNullWhen(true)] out List<TrustedSubtree>? subtrees, [NotNullWhen(false)] out string? problem)
	{
		subtrees = null;
		MerkleTreeCheckpoint checkpoint = update.Checkpoint;

		if (issuer.FindMissingSignatures(policy, HasSigned) is { } missing)
		{
			problem = $"The checkpoint of {checkpoint.TreeSize} entries, or a later one that a consistency proof ties to it, has {missing}.";
			return false;
		}

		List<TrustedSubtree> verified = [];

		foreach ((MerkleTreeLandmark landmark, MerkleTreeLandmark previous) in landmarks)
		{
			foreach ((ulong start, ulong end) in landmark.GetSubtrees(previous))
			{
				if (update.FindSubtree(start, end) is not { } subtree)
				{
					problem = $"The update lacks the subtree [{start}, {end}) of landmark {landmark.Number}.";
					return false;
				}

				if (!MerkleTree.VerifyConsistencyProof(start, end, subtree.Hash.Span, checkpoint.TreeSize, checkpoint.RootHash.Span, subtree.ConsistencyProof.Span))
				{
					problem = $"The consistency proof of the subtree [{start}, {end}) of landmark {landmark.Number} does not verify against the checkpoint.";
					return false;
				}

				verified.Add(new TrustedSubtree(landmark, previous, start, end, subtree.Hash));
			}
		}

		problem = null;
		subtrees = verified;
		return true;

		// Whether the cosigner signed the checkpoint, or a later one that contains it; the empty proof of the former ties the checkpoint to itself.
		bool HasSigned(MerkleTreeCosignerKey key)
		{
			if (update.FindSignature(key.Id) is not { } signature)
			{
				return false;
			}

			MerkleTreeCheckpoint signed = signature.LaterCheckpoint ?? checkpoint;
			return MerkleTree.VerifyConsistencyProof(0, checkpoint.TreeSize, checkpoint.RootHash.Span, signed.TreeSize, signed.RootHash.Span, signature.ConsistencyProof.Span) && key.Verify(logId, signature.Timestamp, 0, signed.TreeSize, signed.RootHash.Span, signature.Signature.Span);
		}
	}

	// A subtree of a landmark, which comes with the one before it, and the hash that is trusted while the landmark is active.
	private sealed record TrustedSubtree(MerkleTreeLandmark Landmark, MerkleTreeLandmark Previous, ulong Start, ulong End, ReadOnlyMemory<byte> Hash);

	// What is known of a log: the subtrees that are trusted, which are those of consecutive landmarks, in order;
	// and the newest landmark and the largest checkpoint that were ever verified, as the log and its landmarks are append-only (Sec. 6.4.1), whether or not the subtrees of that landmark are still trusted.
	private sealed class KnownLog(ImmutableArray<TrustedSubtree> subtrees, MerkleTreeLandmark newest, MerkleTreeCheckpoint checkpoint)
	{
		// No two landmarks have the same subtree: each one of a landmark ends after the tree of the landmark before, and not after its own (Sec. 4.5.1).
		private readonly FrozenDictionary<(ulong Start, ulong End), TrustedSubtree> _byInterval = subtrees.ToFrozenDictionary(static subtree => (subtree.Start, subtree.End));

		public ImmutableArray<TrustedSubtree> Subtrees { get; } = subtrees;

		// The landmarks of the subtrees.
		public ImmutableArray<MerkleTreeLandmark> Landmarks { get; } = [.. subtrees.Select(static subtree => subtree.Landmark).Distinct()];

		public MerkleTreeLandmark Newest { get; } = newest;

		public MerkleTreeCheckpoint Checkpoint { get; } = checkpoint;

		public TrustedSubtree? Find(ulong start, ulong end)
		{
			return _byInterval.GetValueOrDefault((start, end));
		}

		public bool Has(ulong number)
		{
			return Landmarks is [var first, ..] && number >= first.Number && number <= Landmarks[^1].Number;
		}

		// Whether the latest trusted landmark is active, and none before the first one is, as one may be by a clock that is set back: the last of those, after which none of them expires, had expired when the others were added or at an update since.
		public bool HasAllActive(DateTimeOffset time)
		{
			return Subtrees is [{ Previous: var previous }, ..] && !previous.IsActive(time) && Landmarks[^1].IsActive(time);
		}

		// Why the update does not agree with the log as it is known, or null.
		public string? FindConflict(MerkleTreeLandmarkUpdate update)
		{
			MerkleTreeLandmark first = update.Landmarks[0];
			MerkleTreeLandmark last = update.Landmarks[^1];

			if (last.Number < Newest.Number)
			{
				return $"The update ends with landmark {last.Number}, but landmark {Newest.Number} of the log is known.";
			}

			// Each landmark that is known, also the one before the first trusted one, is one of the update, whose landmarks are consecutive, or comes before them.
			foreach (MerkleTreeLandmark known in (MerkleTreeLandmark[])[.. Subtrees.Take(1).Select(static subtree => subtree.Previous), .. Landmarks, Newest])
			{
				if (known.Number < first.Number)
				{
					if (!first.IsAfter(known))
					{
						return $"Landmark {first.Number} of the update has a tree that is too small to come after that of landmark {known.Number}, which is known, or expires before it.";
					}

					continue;
				}

				MerkleTreeLandmark given = update.Landmarks[(int)(known.Number - first.Number)];

				if (given.TreeSize != known.TreeSize || given.Expiration != known.Expiration)
				{
					return string.Create(CultureInfo.InvariantCulture, $"Landmark {given.Number} of the update has a tree of {given.TreeSize} entries and expires at {given.Expiration:u}, but the one that is known has a tree of {known.TreeSize} entries and expires at {known.Expiration:u}.");
				}
			}

			if (update.Checkpoint.TreeSize == Checkpoint.TreeSize && !update.Checkpoint.RootHash.Span.SequenceEqual(Checkpoint.RootHash.Span))
			{
				return $"The checkpoint of {Checkpoint.TreeSize} entries has another root hash than the one of that size that is known.";
			}

			foreach (MerkleTreeSubtree given in update.Subtrees)
			{
				if (Find(given.Start, given.End) is { } known && !given.Hash.Span.SequenceEqual(known.Hash.Span))
				{
					return $"The subtree [{given.Start}, {given.End}) of the update has another hash than the one that is known.";
				}
			}

			return null;
		}

		// The log without the subtrees of the landmarks that have expired, which are the first ones, as none expires before an earlier one.
		public KnownLog WithoutExpired(DateTimeOffset time)
		{
			return Landmarks is [var first, ..] && !first.IsActive(time) ? new KnownLog([.. Subtrees.Where(subtree => subtree.Landmark.IsActive(time))], Newest, Checkpoint) : this;
		}
	}
}
