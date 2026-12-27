using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;

namespace CryptoBase.X509;

// One validation of TrustAnchorCertificateValidator.
// It builds certification paths from the peer's certificate towards the trust anchors depth first, and checks each issuer as it adds it (RFC 5280, Sec. 6.1), so that a failed check moves on to the next candidate.
// The first search follows only the issuers that pass every check and returns the first path that reaches a trust anchor.
// If there is none, a second search, with limits of its own, also follows those that fail, to report the best of the paths that it ends, as RunAsync describes.
// An instance serves one call, which a retrieval may move to another thread, and owns the keys that it imports for the certificates other than the trust anchors.
// IssuerRetrieval finds certificates for its pool and PathRevocation checks its paths.
// Each sees only what the search passes to it, and only the search changes its own state, which the check that it passes to IssuerRetrieval may do.
internal sealed class CertificatePathSearch : IDisposable
{
	// The limits of each search, in order: the candidate issuers, each a signature check whether or not its signature is verified; the name and subtree comparisons, a directoryName counting by its attributes and length; and the entries of the policy graphs.
	public const int MaxCandidates = 100;
	public const long MaxNameComparisons = 1 << 20;
	public const long MaxPolicyGraphEntries = 1 << 16;

	// The edges that revocation may reject, each of which repeats the search, before the validation gives up.
	public const int MaxRejectedEdges = 8;

	private readonly TrustAnchorCertificateValidator _validator;
	private readonly CertificateValidationContext _context;
	private readonly CancellationToken _cancellationToken;
	private readonly DateTimeOffset _time;
	private PathNode _leaf;
	private readonly List<PathNode> _pool = [];
	private readonly Dictionary<TrustAnchorEntry, PathNode> _anchorNodes = [];

	// The encodings of the certificates of the validation, those of the trust anchors with a node included, so that a retrieval adds each once.
	private readonly HashSet<ReadOnlyMemory<byte>> _encodings = new(ByteMemoryComparer.Instance);

	// The certificates of the trust anchors as intermediate ones, which AddCopy creates, as Search describes.
	private readonly List<PathNode> _copies = [];

	// Null for a validation that neither retrieves nor checks revocation, so that it allocates nothing for them.
	// The retrieval of issuers is also null if the validator does not retrieve them, and the revocation checks if it does not check revocation.
	private readonly RetrievalBudget? _budget;
	private readonly IssuerRetrieval? _issuers;
	private readonly PathRevocation? _revocation;

	// The candidates that GetCandidates finds, before it orders them, reused by each call.
	private readonly List<PathNode> _found = [];

	// The path from the peer's certificate, the problems of the edge to each certificate from the one before it, and the intermediate certificates up to each that are not self-issued.
	private readonly List<PathNode> _path = [];
	private readonly List<List<PathProblem>> _edges = [];
	private readonly List<int> _intermediates = [];

	// The landmarks of the validator when the validation started, so that it sees one state of them.
	private readonly MerkleTreeLandmarks _landmarks;

	// The results of the signature checks and of the name constraint checks, by pair of certificates.
	// The latter is created by the first check of name constraints, which most paths lack.
	private readonly Dictionary<long, PathProblem?> _signatures = [];
	private Dictionary<long, PathProblem?>? _nameChecks;

	private int _candidatesLeft = MaxCandidates;
	private long _comparisonsLeft = MaxNameComparisons;
	private long _policyEntriesLeft = MaxPolicyGraphEntries;
	private int _nextIndex;

	private bool _relaxed;
	// The limit that stopped the search, or null while it runs.
	private string? _limit;
	private Attempt? _best;

	// Whether the peer's certificate has no problem of its own, so that a path that passes every check is for the validator's PathFilter and for revocation.
	private bool _acceptable;
	// The paths that the PathFilter refused, so that a repeated search does not ask it again.
	private List<Attempt>? _refused;

	public CertificatePathSearch(TrustAnchorCertificateValidator validator, CertificateValidationContext context, CancellationToken cancellationToken)
	{
		_validator = validator;
		_context = context;
		_cancellationToken = cancellationToken;
		_time = X509Time.TruncateToSeconds(context.TimeProvider.GetUtcNow());
		_landmarks = validator.Landmarks;

		// The certificate of a Merkle Tree CA is no path of its own, as its key signs for no peer.
		IReadOnlyList<Certificate> presented = context.PresentedCertificates;
		TrustAnchorEntry? pinned = validator.FindAnchor(presented[0]) is { MerkleTreeIssuer: null } entry ? entry : null;
		_leaf = new PathNode(presented[0], PathRole.Leaf, _nextIndex++, pinned);
		_encodings.Add(presented[0].Encoded);

		// The others in their order, once each; a copy of a trust anchor is the trust anchor, whose URIs the retrieval of issuers still requests.
		for (int i = 1; i < presented.Count; ++i)
		{
			Certificate certificate = presented[i];

			if (validator.FindAnchor(certificate) is { } anchor)
			{
				GetAnchorNode(anchor);
			}
			else if (_encodings.Add(certificate.Encoded))
			{
				_pool.Add(new PathNode(certificate, PathRole.Intermediate, _nextIndex++));
			}
		}

		if (validator.Retriever is not null || validator.RevocationMode is not X509RevocationMode.NoCheck)
		{
			_budget = new RetrievalBudget(validator.Retriever, context, cancellationToken);

			// Only a trust anchor issues a certificate with a proof, so that a path from one lacks nothing that could be retrieved.
			if (validator is { Retriever: not null, DisableCertificateDownloads: false, Caches: { } caches } && !MerkleTreeProof.IsNamedBy(presented[0].SignatureAlgorithm))
			{
				_issuers = new IssuerRetrieval(caches, _budget, _encodings, _time);
			}

			if (validator.RevocationMode is not X509RevocationMode.NoCheck)
			{
				_revocation = new PathRevocation(validator, _budget, _time, validator.UsesStapledOcspResponse ? context.StapledOcspResponse : default);
			}
		}
	}

	// For a validator that neither retrieves nor checks revocation, which never waits.
	public CertificateValidationResult Run()
	{
		PathProblem[] leafProblems = GetLeafProblems(out PathProblem? identity);

		// A trust anchor presented as the peer's certificate is a path of its own, as its key is trusted and nothing need sign it.
		if (_leaf.Anchor is not null && CheckPinned(ref leafProblems, ref identity) is { } pinned)
		{
			return pinned;
		}

		Push(_leaf, [], 0);
		return Search(relaxed: false) is { } path ? CreateResult(path, CertificatePathEnd.TrustAnchor, leafProblems) : ReportBestPath(identity);
	}

	// As Run, with the retrievals and the revocation checks, which complete synchronously unless they wait for the network.
	public async ValueTask<CertificateValidationResult> RunAsync()
	{
		PathProblem[] leafProblems = GetLeafProblems(out PathProblem? identity);

		if (_leaf.Anchor is not null && CheckPinned(ref leafProblems, ref identity) is { } pinned)
		{
			return pinned;
		}

		Push(_leaf, [], 0);

		// The problems of the peer's certificate alone hold for every path, so that nothing retrieved could make it acceptable.
		PathRevocation? revocation = _acceptable ? _revocation : null;

		while (true)
		{
			_issuers?.DeadEnds.Clear();

			if (Search(relaxed: false) is { } path)
			{
				if (_issuers is { HasSources: true } issuers)
				{
					issuers.Keep(path, GetKnownNodes(), IsSignedBy);
				}

				if (revocation is null)
				{
					return CreateResult(path, CertificatePathEnd.TrustAnchor, leafProblems);
				}

				// A certificate that is revoked, whose stapled OCSP response is not accepted, or whose status no source determines, gives way to another path, such as through a cross-certificate or another issuer that the stapled response names.
				// If none is valid, the first revoked path is reported, or else the first whose status is not known, or else the first whose stapled response is not accepted:
				// a path that got past the stapled response, which then is not why the validation fails, comes before one that did not.
				if (await revocation.CheckAsync(path).ConfigureAwait(false) is not { } problem)
				{
					return CreateResult(path, CertificatePathEnd.TrustAnchor, []);
				}

				if (_best is null || RankRevocation(problem.Error) < RankRevocation(_best.Problems[0].Error))
				{
					_best = new Attempt(path, CertificatePathEnd.TrustAnchor, [problem], 0, 1);
				}

				if (revocation.RejectedEdgeCount > MaxRejectedEdges)
				{
					Stop($"{MaxRejectedEdges} revoked certificates, stapled OCSP responses that are not accepted or certificates of unknown status");
					break;
				}
			}
			else if (!_acceptable || IsStopped || !await RetrieveIssuersAsync().ConfigureAwait(false))
			{
				break;
			}

			RestartSearch();
		}

		return ReportBestPath(identity);

		// The order in which RunAsync reports the problems that PathRevocation finds, the first first.
		static int RankRevocation(CertificateValidationError error)
		{
			return error switch
			{
				CertificateValidationError.Revoked => 0,
				CertificateValidationError.RevocationUnknown => 1,
				_ => 2
			};
		}
	}

	// The problems of the peer's certificate whatever the path: its own, then that of its identity, which ReportBestPath adds after those of the path that it reports.
	private PathProblem[] GetLeafProblems(out PathProblem? identity)
	{
		List<PathProblem> problems = GetProblems(_leaf);
		identity = CheckIdentity();
		_acceptable = problems.Count is 0 && identity is null;
		return identity is { } value ? [.. problems, value] : [.. problems];
	}

	// The peer's certificate, a trust anchor, as a path of its own, which the PathFilter may refuse as any other.
	// If it does, the certificate is then an ordinary peer's certificate, for a path to another trust anchor, and null is returned, unless it then has a problem of its own, such as a signature algorithm that the policy refuses, so that the refusal stands.
	// ReportBestPath reports the refusal if no path is valid.
	private CertificateValidationResult? CheckPinned(ref PathProblem[] leafProblems, ref PathProblem? identity)
	{
		PathNode pinned = _leaf;

		if (Filter([pinned]) is not { } refusal)
		{
			return CreateResult([pinned], CertificatePathEnd.TrustAnchor, leafProblems);
		}

		_leaf = new PathNode(pinned.Certificate, PathRole.Leaf, _nextIndex++) { CopyOf = pinned.Anchor };
		leafProblems = GetLeafProblems(out identity);
		return _acceptable ? null : CreateResult([pinned], CertificatePathEnd.TrustAnchor, [refusal]);
	}

	// The validator's PathFilter on a path that passes every other check but those of revocation: its refusal, or null if it accepts the path, there is none, or the peer's certificate has a problem of its own, which no path could pass.
	private PathProblem? Filter(ReadOnlySpan<PathNode> path)
	{
		if (!_acceptable || _validator.PathFilter is not { } filter)
		{
			return null;
		}

		foreach (Attempt refused in CollectionsMarshal.AsSpan(_refused))
		{
			if (path.SequenceEqual(refused.Path))
			{
				return refused.Problems[0];
			}
		}

		if (filter(_context, ImmutableCollectionsMarshal.AsImmutableArray(GetCertificates(path, out TrustAnchor? anchor)), anchor!) is not { } error)
		{
			return null;
		}

		if (!Enum.IsDefined(error))
		{
			throw new InvalidOperationException("The path filter returned an error that is not defined.");
		}

		// The error promises a stapled response that the validator checks.
		if (error is CertificateValidationError.InvalidOcspResponse && (!_validator.UsesStapledOcspResponse || _context.StapledOcspResponse.IsEmpty))
		{
			throw new InvalidOperationException("The path filter returned InvalidOcspResponse without a stapled OCSP response that the validator checks.");
		}

		PathProblem problem = new(error, "The path filter of the validator refuses the path to {0}.", path[^1]);
		(_refused ??= []).Add(new Attempt([.. path], CertificatePathEnd.TrustAnchor, [problem], 0, 1));
		return problem;
	}

	// Adds to the pool what the retrieval of issuers finds, and returns whether it found anything, so that the search is worth repeating.
	// A trust anchor's certificate that it found is the trust anchor, whose URIs the next round requests.
	private async ValueTask<bool> RetrieveIssuersAsync()
	{
		if (_issuers is null)
		{
			return false;
		}

		List<Certificate> found = await _issuers.RetrieveAsync(GetKnownNodes()).ConfigureAwait(false);

		if (found.Count is 0)
		{
			return false;
		}

		foreach (Certificate certificate in found)
		{
			if (_validator.FindAnchor(certificate) is { } anchor)
			{
				GetAnchorNode(anchor);
			}
			else
			{
				_pool.Add(new PathNode(certificate, PathRole.Intermediate, _nextIndex++));
			}
		}

		_leaf.Candidates = null;

		foreach (PathNode node in _pool)
		{
			node.Candidates = null;
		}

		foreach (PathNode copy in _copies)
		{
			copy.Candidates = null;
		}

		return true;
	}

	// No path is valid, so the relaxed search, with limits of its own, records the paths that it ends, to report the best, whether or not a limit stopped the strict search.
	// It accepts none, as only the strict search decides.
	// A path that only revocation or the PathFilter fails is already the best, the former first, as the filter accepted it.
	private CertificateValidationResult ReportBestPath(PathProblem? identity)
	{
		PathProblem? strictLimit = GetLimit();
		_best ??= _refused?[0];

		if (_best is null)
		{
			RestartSearch();
			_relaxed = true;
			_ = Search(relaxed: true);

			// A limit stopped the relaxed search before it ended a path, so the peer's certificate ends the one reported.
			if (_best is null)
			{
				RecordDeadEnd(_leaf);
			}
		}

		Attempt best = _best ?? throw new InvalidOperationException();
		return CreateResult(best.Path, best.End, [.. best.Problems, .. Optional(strictLimit), .. Optional(GetLimit()), .. Optional(_budget?.Limit), .. Optional(identity)]);
	}

	public void Dispose()
	{
		// The key of a peer's certificate that is a trust anchor is the validator's.
		if (_leaf.CopyOf is null)
		{
			_leaf.Key?.Dispose();
		}

		foreach (PathNode node in _pool)
		{
			node.Key?.Dispose();
		}
	}

	private static IEnumerable<PathProblem> Optional(PathProblem? problem)
	{
		return problem is { } value ? [value] : [];
	}

	// The candidates for the issuer of the last certificate, each tried with the path so far.
	// The strict search follows only the candidates without problems, and returns the first path that reaches a trust anchor, which then has no problem other than those of the peer's certificate, or null.
	// The relaxed search follows the candidates with problems too, one intermediate certificate beyond MaxPathLength at most, records the paths that they end, and returns null.
	private PathNode[]? Search(bool relaxed)
	{
		PathNode child = _path[^1];
		int below = _intermediates[^1];
		bool considered = false;
		bool extended = false;

		PathNode[] candidates = GetCandidates(child);

		// The certificates of the trust anchors that ended a path that failed the policies or the PathFilter, as intermediate ones, in the order of the trust anchors, which come after every candidate.
		// A longer path through such a certificate may pass those, such as one to the root of an intermediate CA that is a trust anchor too, through the policy mappings of its certificate or to a root that the filter accepts.
		List<PathNode>? copies = null;

		for (int i = 0; i < candidates.Length + (copies?.Count ?? 0); ++i)
		{
			PathNode candidate = i < candidates.Length ? candidates[i] : copies![i - candidates.Length];

			if (IsInPath(candidate) || _revocation?.IsRejected(child, candidate) is true)
			{
				continue;
			}

			bool intermediate = candidate.Role is PathRole.Intermediate;
			int intermediates = intermediate && !candidate.SelfIssued ? below + 1 : below;
			bool tooLong = intermediate && intermediates > _validator.MaxPathLength;

			if (tooLong && (!relaxed || intermediates > _validator.MaxPathLength + 1))
			{
				continue;
			}

			_cancellationToken.ThrowIfCancellationRequested();

			if (!TryCountCandidate())
			{
				return null;
			}

			considered = true;
			List<PathProblem> problems = GetProblems(candidate);

			if (!relaxed && problems.Count > 0)
			{
				continue;
			}

			List<PathProblem> edge = CheckEdge(child, candidate, below, tooLong, complete: relaxed);

			if (IsStopped)
			{
				return null;
			}

			if (!relaxed && edge.Count > 0)
			{
				continue;
			}

			Push(candidate, edge, intermediates);
			candidate.Followed = true;
			extended = true;

			if (candidate.Role is not PathRole.Anchor)
			{
				if (Search(relaxed) is { } path)
				{
					return path;
				}
			}
			else
			{
				// RFC 5280, Sec. 6.1, needs the whole path, so its policies are checked when the path reaches a trust anchor.
				// A path that fails gives way to the next candidate.
				PathProblem? policyProblem = CheckPolicies();

				if (relaxed)
				{
					Record(CertificatePathEnd.TrustAnchor, policyProblem);

					// The relaxed search calls no filter, but follows the certificate for the policies as the strict search does, for a path with fewer errors.
					if (policyProblem is not null)
					{
						AddCopy(ref copies, candidate);
					}
				}
				else if (!IsStopped)
				{
					if (policyProblem is null && Filter(CollectionsMarshal.AsSpan(_path)) is null)
					{
						return [.. _path];
					}

					AddCopy(ref copies, candidate);
				}
			}

			Pop();

			if (IsStopped)
			{
				return null;
			}
		}

		if (relaxed)
		{
			if (!considered)
			{
				RecordDeadEnd(child);
			}
		}
		else if (!extended && _issuers?.DeadEnds is { } deadEnds && !deadEnds.Contains(child))
		{
			deadEnds.Add(child);
		}

		return null;
	}

	// The candidates for the issuer of a certificate, those whose subject is its issuer byte for byte: the trust anchors, then the presented certificates in their order.
	// Within each, those whose subject key identifier is the certificate's authority key identifier come first, then those that lack one or the other, then the rest (RFC 5280, Sec. 4.2.1.1).
	private PathNode[] GetCandidates(PathNode child)
	{
		if (child.Candidates is { } cached)
		{
			return cached;
		}

		ReadOnlyMemory<byte> issuer = child.Certificate.Issuer;
		List<PathNode> found = _found;
		found.Clear();

		foreach (TrustAnchorEntry anchor in _validator.FindAnchorsBySubject(issuer))
		{
			found.Add(GetAnchorNode(anchor));
		}

		int anchors = found.Count;
		ReadOnlySpan<byte> issuerName = issuer.Span;

		foreach (PathNode node in _pool)
		{
			if (node != child && node.Certificate.Subject.Span.SequenceEqual(issuerName))
			{
				found.Add(node);
			}
		}

		ReadOnlySpan<PathNode> all = CollectionsMarshal.AsSpan(found);
		PathNode[] candidates = all.IsEmpty ? [] : new PathNode[all.Length];
		int count = AddByKeyIdentifier(candidates, 0, all.Slice(0, anchors), child.AuthorityKeyIdentifier);
		AddByKeyIdentifier(candidates, count, all.Slice(anchors), child.AuthorityKeyIdentifier);
		child.Candidates = candidates;
		return candidates;
	}

	private PathNode GetAnchorNode(TrustAnchorEntry anchor)
	{
		ref PathNode? node = ref CollectionsMarshal.GetValueRefOrAddDefault(_anchorNodes, anchor, out bool exists);

		if (!exists)
		{
			node = new PathNode(anchor.Certificate, PathRole.Anchor, _nextIndex++, anchor);
			_encodings.Add(anchor.Certificate.Encoded);
		}

		return node!;
	}

	// Adds to copies the certificate of a trust anchor as an intermediate one, created once, unless the anchor has no certificate or is a Merkle Tree CA, whose key signs no certificate.
	private void AddCopy(ref List<PathNode>? copies, PathNode anchor)
	{
		if (anchor.Anchor is not { IsBare: false, MerkleTreeIssuer: null } entry)
		{
			return;
		}

		if (anchor.IntermediateCopy is not { } copy)
		{
			// The index of the trust anchor's node, so that the cache of signatures holds those that its key verified.
			copy = anchor.IntermediateCopy = new PathNode(anchor.Certificate, PathRole.Intermediate, anchor.Index) { CopyOf = entry };
			_copies.Add(copy);
		}

		(copies ??= []).Add(copy);
	}

	// Writes the candidates to ordered from count on, in the tiers that GetCandidates describes, and returns the new count.
	private static int AddByKeyIdentifier(PathNode[] ordered, int count, ReadOnlySpan<PathNode> candidates, ReadOnlyMemory<byte>? authorityKeyIdentifier)
	{
		for (int tier = 0; tier < 3; ++tier)
		{
			foreach (PathNode candidate in candidates)
			{
				int match = authorityKeyIdentifier is not { } wanted || candidate.SubjectKeyIdentifier is not { } actual ? 1 : wanted.Span.SequenceEqual(actual.Span) ? 0 : 2;

				if (match == tier)
				{
					ordered[count++] = candidate;
				}
			}
		}

		return count;
	}

	// A candidate whose subject, subject alternative names, taken as a set, and key are those of a certificate of the path would make a cycle (RFC 4158, Secs. 2.4.2 and 5.2).
	// One that differs in its alternative names is another certificate of the CA, such as one under a bridge CA that maps policies.
	// The peer's certificate is no candidate, so one of its name and key repeats nothing: it is a CA's certificate of the key of a self-signed peer's certificate, such as a device's.
	// A trust anchor ends the path, so it makes none, and repeats only its own certificate, as the peer's or as an intermediate one.
	// One with the name and key of another certificate of the path is the issuer of that certificate's issuer, such as of a self-signed certificate of a device whose name and key the caller trusts.
	private bool IsInPath(PathNode candidate)
	{
		Certificate certificate = candidate.Certificate;
		bool anchor = candidate.Role is PathRole.Anchor;

		foreach (PathNode node in CollectionsMarshal.AsSpan(_path)[(anchor ? 0 : 1)..])
		{
			if (anchor
				? node.Certificate.Encoded.Span.SequenceEqual(certificate.Encoded.Span)
				: node.Certificate.Subject.Span.SequenceEqual(certificate.Subject.Span) && node.Certificate.PublicKeyInfo.Encoded.Span.SequenceEqual(certificate.PublicKeyInfo.Encoded.Span) && HaveSameNames(node.GetSortedAlternativeNames(), candidate.GetSortedAlternativeNames()))
			{
				return true;
			}
		}

		return false;

		static bool HaveSameNames(GeneralName[] first, GeneralName[] second)
		{
			if (first.Length != second.Length)
			{
				return false;
			}

			for (int i = 0; i < first.Length; ++i)
			{
				if (PathNode.CompareNames(first[i], second[i]) is not 0)
				{
					return false;
				}
			}

			return true;
		}
	}

	// The checks of the edge from the last certificate of the path to a candidate for its issuer, other than the candidate's own.
	// complete makes every check, and otherwise the first problem ends them.
	private List<PathProblem> CheckEdge(PathNode child, PathNode issuer, int below, bool tooLong, bool complete)
	{
		List<PathProblem> problems = [];

		// RFC 5280, Sec. 6.1.4 (l), with MaxPathLength as the max_path_length of the trust anchor.
		if (tooLong)
		{
			problems.Add(new PathProblem(CertificateValidationError.NotValidForUsage, $"The path has more than {_validator.MaxPathLength} intermediate certificates that are not self-issued, the most that the validator allows."));
		}

		// RFC 5280, Sec. 6.1.4 (l) and (m): the pathLenConstraint of a CA, the trust anchor's included, bounds the intermediate certificates below it that are not self-issued.
		if (issuer.PathLengthConstraint is { } limit && below > limit)
		{
			problems.Add(new PathProblem(CertificateValidationError.NotValidForUsage, $"{{0}} allows {limit} intermediate certificates that are not self-issued below it, and the path has {below}.", issuer));
		}

		// draft-ietf-plants-merkle-tree-certs-09, Sec. 12.9: the logs of a Merkle Tree CA do not have what a CA below it issues, so one whose policy asks for transparency issues only the peer's certificate.
		// A pathLenConstraint of zero would not ensure that, as it allows an intermediate certificate that is self-issued.
		if (child.Role is not PathRole.Leaf && issuer.Anchor?.MerkleTreeIssuer is { Authority.CosignerPolicy.RequiredOperators: > 0 })
		{
			problems.Add(new PathProblem(CertificateValidationError.NotValidForUsage, "{0} issues another certificate of the path, but {1}, a Merkle Tree CA whose cosigner policy requires transparency, may issue only the peer's certificate.", child, issuer));
		}

		if (problems.Count > 0 && !complete)
		{
			return problems;
		}

		// RFC 5280, Sec. 6.1.3 (b) and (c), and 6.1.4 (g): the name constraints of a CA apply to every certificate below it but the self-issued intermediate ones.
		if (issuer.NameConstraints is { } constraints)
		{
			for (int i = 0; i < _path.Count; ++i)
			{
				PathNode node = _path[i];

				if (i > 0 && node.SelfIssued)
				{
					continue;
				}

				PathProblem? problem = CheckNames(issuer, constraints, node);

				if (IsStopped)
				{
					return problems;
				}

				if (problem is { } value)
				{
					problems.Add(value);

					if (!complete)
					{
						return problems;
					}
				}
			}
		}

		// RFC 5280, Sec. 6.1.3 (a)(1).
		// An issuer whose key cannot be used has the problem already, so the edge fails without a signature.
		if (issuer.Key is { } key && CheckSignature(child, issuer, key) is { } signatureProblem)
		{
			problems.Add(signatureProblem);
		}

		return problems;
	}

	// Whether an issuer issued a certificate, once for each pair: null if it did, and otherwise why not.
	// A Merkle Tree CA does so by a proof in the place of the signature, which only the CA can check, and any other issuer by a signature that its key verifies.
	private PathProblem? CheckSignature(PathNode child, PathNode issuer, ISignatureKey key)
	{
		long pair = child.PairWith(issuer);

		if (!_signatures.TryGetValue(pair, out PathProblem? problem))
		{
			problem = issuer.Anchor?.MerkleTreeIssuer is { } merkleTreeIssuer
				? merkleTreeIssuer.CheckCertificate(child.Certificate, _landmarks, _time, _validator.AlgorithmPolicy)
				: VerifySignature(child, key);
			_signatures.Add(pair, problem);
		}

		// The certificate of a trust anchor as an intermediate one shares the pairs of the anchor, so the problem names the nodes of this check.
		return problem is { } found ? found with { Subject = child, Other = issuer } : null;
	}

	private PathProblem? VerifySignature(PathNode child, ISignatureKey key)
	{
		if (child.Certificate.VerifySignature(key))
		{
			return null;
		}

		AlgorithmIdentifier algorithm = child.Certificate.SignatureAlgorithm;

		if (MerkleTreeProof.IsNamedBy(algorithm))
		{
			return new PathProblem(CertificateValidationError.InvalidSignature, "{0} has a proof of a Merkle Tree CA in place of a signature, but {1} is not one that the validator trusts.");
		}

		// An algorithm that the validator cannot verify is the problem of the certificate, whoever issued it.
		return (algorithm.TryGetSignatureAlgorithm(out _) ? null : CheckSignatureAlgorithm(child)) ?? new PathProblem(CertificateValidationError.InvalidSignature, "The signature of {0} does not verify with the key of {1}.");
	}

	// The names of a certificate against the name constraints of a CA, once for each pair.
	// Stops the search, and returns null, if the comparisons would exceed the limit.
	private PathProblem? CheckNames(PathNode issuer, NameConstraints constraints, PathNode node)
	{
		long pair = issuer.PairWith(node);
		Dictionary<long, PathProblem?> nameChecks = _nameChecks ??= [];

		// The certificate of a trust anchor as an intermediate one shares the pairs of the anchor, so the problem names the nodes of this check.
		if (nameChecks.TryGetValue(pair, out PathProblem? cached))
		{
			return cached is { } found ? found with { Subject = node, Other = issuer } : null;
		}

		PathProblem? problem = null;

		if (node.GetNames() is not { } names)
		{
			problem = new PathProblem(CertificateValidationError.Malformed, "The subject alternative name extension of {0} does not decode, so the name constraints of {1} cannot be checked.", node, issuer);
		}
		else
		{
			long comparisons = constraints.CountComparisons(names);

			if (comparisons > _comparisonsLeft)
			{
				Stop($"{MaxNameComparisons} comparisons of names with name constraints");
				return null;
			}

			_comparisonsLeft -= comparisons;

			if (constraints.Check(names, out string? text) is { } error)
			{
				problem = new PathProblem(error, "{0} " + text + ".", node, issuer);
			}
		}

		nameChecks.Add(pair, problem);
		return problem;
	}

	// Stops the search, and returns null, if the entries of the graph would exceed the limit.
	private PathProblem? CheckPolicies()
	{
		PathProblem? problem = PolicyGraph.Check(_path, _validator, ref _policyEntriesLeft, out bool limitReached);

		if (limitReached)
		{
			Stop($"{MaxPolicyGraphEntries} entries of the policy graphs");
		}

		return problem;
	}

	// The problems of a certificate whatever path it is in, found once.
	private List<PathProblem> GetProblems(PathNode node)
	{
		if (node.Problems is { } cached)
		{
			return cached;
		}

		List<PathProblem> problems = [];

		// RFC 5280, Sec. 6.1.1 (d): a trust anchor without a certificate has nothing else to check.
		if (node.Anchor is { IsBare: true })
		{
			CheckKey(node, problems);
			node.Problems = problems;
			return problems;
		}

		Certificate certificate = node.Certificate;
		DecodedExtensions decoded = certificate.DecodedExtensions;

		// RFC 5280, Sec. 6.1.3 (a)(2): the validity period includes both ends, to the second.
		if (!certificate.IsValidAt(_time))
		{
			problems.Add(new PathProblem(CertificateValidationError.Expired, string.Create(CultureInfo.InvariantCulture, $"{{0}} is valid from {certificate.NotBefore:u} to {certificate.NotAfter:u}, which leaves out the validation time, {_time:u}."), node));
		}

		// RFC 5280, Sec. 4.1.2.4: the issuer, which links the certificate to the subject of the next, must not be empty.
		// A trust anchor's issuer links nothing.
		if (node.Anchor is null && X509Name.IsEmpty(certificate.Issuer.Span))
		{
			problems.Add(new PathProblem(CertificateValidationError.Malformed, "{0} has an empty issuer name.", node));
		}

		CheckExtensions(node, problems);

		switch (node.Role)
		{
			case PathRole.Leaf:
			{
				// RFC 5280, Sec. 4.2.1.12: the peer's certificate needs the usage if it has the extension; anyExtendedKeyUsage does not stand for it in TLS.
				bool acceptsAny = !_context.Usage.IsTls;

				if (decoded.ExtendedKeyUsage.Value is { } usage && !usage.Contains(_context.KeyPurpose) && !(acceptsAny && usage.Contains(ExtendedKeyUsage.AnyExtendedKeyUsage)))
				{
					problems.Add(new PathProblem(CertificateValidationError.NotValidForUsage, $"{{0}} has an extended key usage extension without {_context.Purpose.Name}{(acceptsAny ? " or anyExtendedKeyUsage" : "")}.", node));
				}

				// RFC 5280, Sec. 4.2.1.10: only CAs constrain names, for the certificates that they issue, so the constraints of a CA that is the peer's certificate apply to nothing of the path.
				if ((decoded.NameConstraints.Value is not null || decoded.NameConstraints.Error is not null) && decoded.BasicConstraints.Value is not { CertificateAuthority: true })
				{
					problems.Add(new PathProblem(CertificateValidationError.NotValidForUsage, "{0} has a name constraints extension, which only a CA certificate may have.", node));
				}

				break;
			}
			case PathRole.Intermediate:
			{
				// RFC 5280, Sec. 6.1.4 (k): an intermediate certificate, whatever its version, must be a CA certificate.
				if (decoded.BasicConstraints.Error is null && decoded.BasicConstraints.Value is not { CertificateAuthority: true })
				{
					problems.Add(new PathProblem(CertificateValidationError.NotValidForUsage, decoded.BasicConstraints.Value is null ? "{0} issues another certificate of the path, but has no basic constraints extension." : "{0} issues another certificate of the path, but its basic constraints do not assert cA.", node));
				}

				CheckIssuer(node, problems);
				break;
			}
			default:
			{
				// A trust anchor needs no basic constraints extension, as a version 1 certificate has none, but one that it has must assert cA.
				if (decoded.BasicConstraints.Value is { CertificateAuthority: false })
				{
					problems.Add(new PathProblem(CertificateValidationError.NotValidForUsage, "{0} is a trust anchor whose basic constraints do not assert cA.", node));
				}

				CheckIssuer(node, problems);
				break;
			}
		}

		// Nothing relies on the signature of a trust anchor.
		if (node.Anchor is null && CheckSignatureAlgorithm(node) is { } algorithmProblem)
		{
			problems.Add(algorithmProblem);
		}

		CheckKey(node, problems);
		node.Problems = problems;
		return problems;
	}

	// RFC 5280, Sec. 4.2: a critical extension must be one that the validator processes.
	// The authority and subject key identifier extensions must not be critical (Secs. 4.2.1.1 and 4.2.1.2), the policy constraints and inhibit anyPolicy extensions of a certificate that takes part in policy processing must be (Secs. 4.2.1.11 and 4.2.1.14), as must the Merkle Tree CA extension (draft-ietf-plants-merkle-tree-certs-09, Sec. 5.5), and the extensions that decode on first use must decode.
	private static void CheckExtensions(PathNode node, List<PathProblem> problems)
	{
		IReadOnlyList<CertificateExtension> extensions = node.Certificate.Extensions;
		DecodedExtensions decoded = node.Certificate.DecodedExtensions;

		// Most certificates have neither extension, and their other extensions are not compared with the two.
		bool hasPolicyExtensions = decoded.PolicyConstraints.Value is not null || decoded.PolicyConstraints.Error is not null || decoded.InhibitAnyPolicy.Value is not null || decoded.InhibitAnyPolicy.Error is not null;

		// Indexed, as an enumerator of the interface would be allocated.
		for (int i = 0; i < extensions.Count; ++i)
		{
			CertificateExtension extension = extensions[i];

			if (!extension.Critical)
			{
				if (hasPolicyExtensions && node.Anchor is null && extension.Oid is DecodedExtensions.PolicyConstraintsOid or DecodedExtensions.InhibitAnyPolicyOid)
				{
					problems.Add(new PathProblem(CertificateValidationError.Malformed, $"{{0}} does not mark its {(extension.Oid is DecodedExtensions.PolicyConstraintsOid ? "policy constraints" : "inhibit anyPolicy")} extension critical, which RFC 5280 requires.", node));
				}
				else if (extension.Oid is CertificateExtension.MerkleTreeAuthority)
				{
					problems.Add(new PathProblem(CertificateValidationError.Malformed, "{0} does not mark its Merkle Tree CA extension critical, which the draft of Merkle Tree Certificates requires.", node));
				}

				continue;
			}

			switch (extension.Oid)
			{
				case CertificateExtension.BasicConstraints or CertificateExtension.KeyUsage or CertificateExtension.ExtendedKeyUsage or CertificateExtension.SubjectAlternativeName or DecodedExtensions.NameConstraintsOid or DecodedExtensions.PolicyMappingsOid or DecodedExtensions.PolicyConstraintsOid or DecodedExtensions.InhibitAnyPolicyOid:
				{
					break;
				}
				case DecodedExtensions.CertificatePoliciesOid:
				{
					// RFC 5280, Sec. 4.2.1.4: the qualifiers of a critical extension must be ones that the validator interprets, unless the certificate takes no part in policy processing.
					if (node.Anchor is null && decoded.CertificatePolicies.Value is { HasUnrecognizedQualifier: true })
					{
						problems.Add(new PathProblem(CertificateValidationError.NotValidForUsage, "{0} has a critical certificate policies extension with a qualifier that the validator does not interpret.", node));
					}

					break;
				}
				case CertificateExtension.CrlDistributionPoints:
				{
					// RFC 5280, Sec. 4.2.1.13: the extension should not be critical, but is understood; revocation checks use it.
					if (decoded.CrlDistributionPoints.Error is not null)
					{
						problems.Add(new PathProblem(CertificateValidationError.Malformed, "{0} has a critical CRL distribution points extension that does not decode.", node));
					}

					break;
				}
				case CertificateExtension.MerkleTreeAuthority:
				{
					// Only the caller makes a Merkle Tree CA a trust anchor, with the policy that it is held to, and MerkleTreeAuthority has read the extension of one.
					if (node.Anchor?.MerkleTreeIssuer is null)
					{
						problems.Add(new PathProblem(CertificateValidationError.NotValidForUsage, $"{{0}} is the certificate of a Merkle Tree CA, which only a trust anchor made from a {nameof(MerkleTreeAuthority)} may be.", node));
					}

					break;
				}
				case CertificateExtension.AuthorityKeyIdentifier or CertificateExtension.SubjectKeyIdentifier:
				{
					problems.Add(new PathProblem(CertificateValidationError.Malformed, $"{{0}} marks its {(extension.Oid is CertificateExtension.AuthorityKeyIdentifier ? "authority" : "subject")} key identifier extension critical, which RFC 5280 forbids.", node));
					break;
				}
				default:
				{
					problems.Add(new PathProblem(CertificateValidationError.NotValidForUsage, $"{{0}} has the critical extension {extension.Oid}, which the validator does not recognize.", node));
					break;
				}
			}
		}

		if (node.Anchor is null)
		{
			CheckRevocationExemption(node, problems);
		}

		AddIfUndecoded(decoded.BasicConstraints.Error, "basic constraints");
		AddIfUndecoded(decoded.ExtendedKeyUsage.Error, "extended key usage");
		AddIfUndecoded(decoded.SubjectAlternativeName.Error, "subject alternative name");
		AddIfUndecoded(decoded.NameConstraints.Error, "name constraints");
		AddIfUndecoded(decoded.AuthorityKeyIdentifier.Error, "authority key identifier");
		AddIfUndecoded(decoded.SubjectKeyIdentifier.Error, "subject key identifier");
		AddIfUndecoded(decoded.CertificatePolicies.Error, "certificate policies");
		AddIfUndecoded(decoded.PolicyMappings.Error, "policy mappings");
		AddIfUndecoded(decoded.PolicyConstraints.Error, "policy constraints");
		AddIfUndecoded(decoded.InhibitAnyPolicy.Error, "inhibit anyPolicy");

		void AddIfUndecoded(AsnContentException? error, string name)
		{
			if (error is not null)
			{
				problems.Add(new PathProblem(CertificateValidationError.Malformed, $"{{0}} has a {name} extension that does not decode.", node));
			}
		}
	}

	// RFC 9608, Sec. 3: a certificate that breaks these rules is invalid, whether or not revocation is checked.
	// A value that is not NULL exempts nothing and is an error too.
	private static void CheckRevocationExemption(PathNode node, List<PathProblem> problems)
	{
		DecodedExtensions decoded = node.Certificate.DecodedExtensions;

		if (decoded.OcspNoCheck.Error is not null)
		{
			problems.Add(new PathProblem(CertificateValidationError.Malformed, "{0} has an ocsp-nocheck extension whose value is not NULL.", node));
		}

		if (decoded.NoRevocationAvailable.Error is not null)
		{
			problems.Add(new PathProblem(CertificateValidationError.Malformed, "{0} has a noRevAvail extension whose value is not NULL.", node));
		}

		if (decoded.FindNoRevocationAvailableProblem() is { } problem)
		{
			problems.Add(new PathProblem(CertificateValidationError.Malformed, $"{{0}} {problem}.", node));
		}
	}

	// The checks of a CA certificate, a trust anchor's included, that do not depend on the path.
	private void CheckIssuer(PathNode node, List<PathProblem> problems)
	{
		Certificate certificate = node.Certificate;
		DecodedExtensions decoded = certificate.DecodedExtensions;

		// RFC 5280, Sec. 6.1.4 (n).
		if (certificate.KeyUsage is { } keyUsage && (keyUsage & X509KeyUsageFlags.KeyCertSign) is 0)
		{
			problems.Add(new PathProblem(CertificateValidationError.NotValidForUsage, "{0} issues another certificate of the path, but its key usage extension does not assert keyCertSign.", node));
		}

		// A CA's extended key usage extension, if any, restricts the certificates below it: it must have the usage or anyExtendedKeyUsage.
		if (decoded.ExtendedKeyUsage.Value is { } usage && !usage.Contains(_context.KeyPurpose) && !usage.Contains(ExtendedKeyUsage.AnyExtendedKeyUsage))
		{
			problems.Add(new PathProblem(CertificateValidationError.NotValidForUsage, $"{{0}} has an extended key usage extension with neither {_context.Purpose.Name} nor anyExtendedKeyUsage.", node));
		}
	}

	// The signature algorithm of a certificate other than a trust anchor, whatever its issuer.
	// A signature that only the policy's SignatureAlgorithms refuse is verified all the same, so that the path reported tells a forged certificate from a refused one.
	private PathProblem? CheckSignatureAlgorithm(PathNode node)
	{
		AlgorithmIdentifier algorithm = node.Certificate.SignatureAlgorithm;

		if (_validator.AlgorithmPolicy.CheckSignatureAlgorithm(algorithm) is not { } error)
		{
			return null;
		}

		if (error is CertificateValidationError.WeakAlgorithm)
		{
			return new PathProblem(error, $"{{0}} is signed with {algorithm.Oid}, which the policy refuses.", node);
		}

		// A proof is no problem of the certificate alone, as only CheckSignature knows the issuer.
		return MerkleTreeProof.IsNamedBy(algorithm) ? null : new PathProblem(error, $"{{0}} is signed with {algorithm.Oid}, which the validator does not support.", node);
	}

	// The key against the policy, and imported: an intermediate certificate's to verify the certificate below it, and the peer's, which the caller verifies with, to learn that it is supported.
	private void CheckKey(PathNode node, List<PathProblem> problems)
	{
		SubjectPublicKeyInfo info = node.Certificate.PublicKeyInfo;

		if (_validator.AlgorithmPolicy.CheckPublicKey(info, out string? reason) is { } policyError)
		{
			problems.Add(new PathProblem(policyError, "{0} " + reason + ".", node));
			return;
		}

		if (info.KeyAlgorithm.EstablishmentKey is { } establishment)
		{
			CheckEstablishmentKey(node, establishment, problems);
			return;
		}

		bool signsNoCertificate = _validator.SignsNoCertificate(node.Certificate);

		if (signsNoCertificate && node.Role is PathRole.Intermediate)
		{
			problems.Add(new PathProblem(CertificateValidationError.NotValidForUsage, "{0} issues another certificate of the path, but its key is that of a Merkle Tree CA, which signs no certificate.", node));
			return;
		}

		// IssuerKeyAlgorithms is for the keys that sign the certificates of the path, which the peer's does not.
		// A key of another type is imported all the same, so that the path reported has its signatures verified.
		bool accepted = node.Role is PathRole.Leaf || _validator.AlgorithmPolicy.AcceptsIssuerKey(info.KeyAlgorithm);

		if (!accepted)
		{
			problems.Add(new PathProblem(CertificateValidationError.WeakAlgorithm, $"{{0}} issues another certificate of the path, but its key is of the type {info.KeyAlgorithm}, which the policy does not accept of an issuer.", node));
		}

		// The peer's key verifies only the certificate's own signature, if it is self-issued, to tell whether a path that ends with it ends at a self-signed certificate.
		bool verifies = node.Role is not PathRole.Leaf || node is { Anchor: null, SelfIssued: true } && !signsNoCertificate;

		ISignatureKey? key;
		CertificateValidationError error;
		string? message;

		// The certificate of a trust anchor as an intermediate one has the key that the validator imported, which the search does not own.
		if ((node.Anchor ?? node.CopyOf) is { } anchor)
		{
			(key, error, message) = (anchor.Key, anchor.ImportError, anchor.ImportMessage);
		}
		else
		{
			key = TrustAnchorCertificateValidator.ImportKey(_validator.ImportPublicKey, info, out error, out message);

			if (!verifies)
			{
				key?.Dispose();
			}
		}

		if (key is null)
		{
			problems.Add(new PathProblem(error, $"{{0}} has a key that the validator cannot import: {PathProblem.Escape(message ?? "")}", node));
			return;
		}

		if (verifies)
		{
			node.Key = key;
		}

		if (accepted && node.Anchor?.MerkleTreeIssuer?.CheckCosigners(_validator.AlgorithmPolicy) is { } cosignerProblem)
		{
			problems.Add(cosignerProblem with { Subject = node });
		}
	}

	// A key that cannot sign, which the importer is not asked for; the caller's own import checks the key itself, such as the modulus check of FIPS 203, Sec. 7.2.
	private void CheckEstablishmentKey(PathNode node, (string Name, int Length, X509KeyUsageFlags KeyUsage) establishment, List<PathProblem> problems)
	{
		Certificate certificate = node.Certificate;
		string name = establishment.Name;

		// Whatever the role and usage, so that a malformed key is reported as such.
		int length = certificate.PublicKeyInfo.PublicKey.Length;

		if (length != establishment.Length)
		{
			problems.Add(new PathProblem(CertificateValidationError.Malformed, string.Create(CultureInfo.InvariantCulture, $"{{0}} has an {name} key of {length} bytes rather than {establishment.Length}."), node));
		}

		if (node.Role is not PathRole.Leaf)
		{
			problems.Add(new PathProblem(CertificateValidationError.NotValidForUsage, $"{{0}} issues another certificate of the path, but has an {name} key, which cannot sign.", node));
			return;
		}

		if (_context.Usage.IsTls)
		{
			problems.Add(new PathProblem(CertificateValidationError.NotValidForUsage, $"{{0}} has an {name} key, which cannot sign, but {_context.Purpose.Name} needs a key that signs.", node));
			return;
		}

		if (certificate.KeyUsage is not { } keyUsage)
		{
			return;
		}

		// RFC 9935, Sec. 5: keyEncipherment alone for ML-KEM; RFC 8410, Sec. 5: keyAgreement for X25519 and X448, with encipherOnly or decipherOnly at most.
		if (establishment.KeyUsage is X509KeyUsageFlags.KeyAgreement)
		{
			if (keyUsage is not (X509KeyUsageFlags.KeyAgreement or X509KeyUsageFlags.KeyAgreement | X509KeyUsageFlags.EncipherOnly or X509KeyUsageFlags.KeyAgreement | X509KeyUsageFlags.DecipherOnly))
			{
				problems.Add(new PathProblem(CertificateValidationError.NotValidForUsage, $"{{0}} has an {name} key, but its key usage extension asserts other than keyAgreement, with encipherOnly or decipherOnly at most.", node));
			}
		}
		else if (keyUsage is not X509KeyUsageFlags.KeyEncipherment)
		{
			problems.Add(new PathProblem(CertificateValidationError.NotValidForUsage, $"{{0}} has an {name} key, but its key usage extension asserts other than keyEncipherment alone.", node));
		}
	}

	// The host name or the mail address of the context, of which at most one is set.
	private PathProblem? CheckIdentity()
	{
		string? hostName = _context.HostName;

		if ((hostName ?? _context.EmailAddress) is not { } identity)
		{
			return null;
		}

		string kind = hostName is null ? "mail address" : "host";

		try
		{
			return (hostName is null ? _leaf.Certificate.MatchEmailAddress(identity) : _leaf.Certificate.MatchHostName(identity)) switch
			{
				IdentityMatch.Match => null,
				IdentityMatch.MalformedExtension => new PathProblem(CertificateValidationError.Malformed, $"The subject alternative name extension of {{0}} does not decode, so the certificate identifies no {kind}.", _leaf),
				_ => new PathProblem(CertificateValidationError.NameMismatch, $"{{0}} does not identify {PathProblem.Escape(identity)}.", _leaf)
			};
		}
		catch (ArgumentException)
		{
			string escaped = PathProblem.Escape(identity);
			string message = hostName is null ? $"The mail address {escaped} is not a Dot-string, \"@\" and a mail domain." : $"The host name {escaped} is neither a DNS name nor an IP address.";
			return new PathProblem(CertificateValidationError.NameMismatch, message, _leaf);
		}
	}

	private void Push(PathNode node, List<PathProblem> edge, int intermediates)
	{
		_path.Add(node);
		_edges.Add(edge);
		_intermediates.Add(intermediates);
	}

	private void Pop()
	{
		_path.RemoveAt(_path.Count - 1);
		_edges.RemoveAt(_edges.Count - 1);
		_intermediates.RemoveAt(_intermediates.Count - 1);
	}

	// Back to the peer's certificate, with new limits.
	// A search that follows a retrieval or a revocation repeats the checks from their caches.
	private void RestartSearch()
	{
		while (_path.Count > 1)
		{
			Pop();
		}

		(_limit, _candidatesLeft, _comparisonsLeft, _policyEntriesLeft) = (null, MaxCandidates, MaxNameComparisons, MaxPolicyGraphEntries);
	}

	private bool IsStopped => _limit is not null;

	// A limit stops the search, which the result reports.
	// One that stops the strict search fails the validation, as a valid path may be among those left, and one that stops the relaxed search leaves out the paths that it did not end.
	private void Stop(string limit)
	{
		_limit ??= $"The search for {(_relaxed ? "the path to report" : "a valid path")} stopped at the limit of {limit}.";
	}

	private bool TryCountCandidate()
	{
		if (_candidatesLeft is 0)
		{
			Stop($"{MaxCandidates} candidate issuers");
			return false;
		}

		--_candidatesLeft;
		return true;
	}

	private PathProblem? GetLimit()
	{
		return _limit is { } text ? new PathProblem(CertificateValidationError.Unspecified, text) : null;
	}

	private void RecordDeadEnd(PathNode last)
	{
		(CertificatePathEnd end, string text) = IsSelfSigned(last)
			? (CertificatePathEnd.UntrustedRoot, "{0} is self-signed, but not a trust anchor.")
			: (CertificatePathEnd.MissingIssuer, "No issuer of {0} was found that leads to a trust anchor.");

		Record(end, new PathProblem(CertificateValidationError.UntrustedRoot, text, last));
	}

	// Whether a certificate is self-signed: self-issued, with a signature that its own key verifies.
	// One whose signature cannot be verified, as its algorithm or key is not supported, is not.
	// The check counts as no candidate: CheckSignature caches it, so that it costs at most one verification for each certificate.
	private bool IsSelfSigned(PathNode node)
	{
		return node is { SelfIssued: true, Key: { } key } && CheckSignature(node, node, key) is null;
	}

	// The certificates of the validation: the peer's, the others in the order of the pool, and those of the trust anchors.
	private PathNode[] GetKnownNodes()
	{
		return [_leaf, .. _pool, .. _copies, .. _anchorNodes.Values];
	}

	// Whether a CA of the path issued a certificate, for the cache of issuers.
	private bool IsSignedBy(PathNode node, PathNode ca)
	{
		return ca.Key is { } key && CheckSignature(node, ca, key) is null;
	}

	// Keeps the path if it is the best so far: one that ends at a trust anchor before one that ends at a self-signed certificate before a partial one, then the one with the fewest errors, then the first.
	private void Record(CertificatePathEnd end, PathProblem? endProblem)
	{
		List<PathProblem> problems = [];

		for (int i = 0; i < _path.Count; ++i)
		{
			problems.AddRange(_path[i].Problems ?? []);
			problems.AddRange(_edges[i]);
		}

		if (endProblem is { } value)
		{
			problems.Add(value);
		}

		int rank = end switch
		{
			CertificatePathEnd.TrustAnchor => 0,
			CertificatePathEnd.UntrustedRoot => 1,
			_ => 2
		};

		int errors = CountErrors(problems);

		if (_best is null || rank < _best.Rank || rank == _best.Rank && errors < _best.Errors)
		{
			_best = new Attempt([.. _path], end, [.. problems], rank, errors);
		}
	}

	private static int CountErrors(List<PathProblem> problems)
	{
		int seen = 0;

		foreach (PathProblem problem in problems)
		{
			seen |= 1 << (int)problem.Error;
		}

		return System.Numerics.BitOperations.PopCount((uint)seen);
	}

	// The certificates of a path, as a result has them: without the carrier of a trust anchor that has no certificate.
	// anchor is the trust anchor that the path ends at, if it does.
	private static Certificate[] GetCertificates(ReadOnlySpan<PathNode> path, out TrustAnchor? anchor)
	{
		TrustAnchorEntry? entry = path[^1].Anchor;
		anchor = entry?.TrustAnchor;

		if (entry is { IsBare: true })
		{
			path = path.Slice(0, path.Length - 1);
		}

		Certificate[] certificates = new Certificate[path.Length];

		for (int i = 0; i < path.Length; ++i)
		{
			certificates[i] = path[i].Certificate;
		}

		return certificates;
	}

	private static CertificateValidationResult CreateResult(PathNode[] path, CertificatePathEnd end, ReadOnlySpan<PathProblem> problems)
	{
		List<CertificateValidationError> errors = new(problems.Length);
		List<string> messages = [];

		foreach (PathProblem problem in problems)
		{
			errors.Add(problem.Error);
			string message = problem.Format(path);

			if (!messages.Contains(message))
			{
				messages.Add(message);
			}
		}

		Certificate[] certificates = GetCertificates(path, out TrustAnchor? anchor);
		return CertificateValidationResult.CreateOwned(errors, certificates, end, messages.Count > 0 ? string.Join(" ", messages) : null, end is CertificatePathEnd.TrustAnchor ? anchor : null);
	}

	private sealed record Attempt(PathNode[] Path, CertificatePathEnd End, PathProblem[] Problems, int Rank, int Errors);
}

internal enum PathRole
{
	Leaf,
	Intermediate,
	Anchor
}

// A certificate in one validation, with what the search learns of it.
internal sealed class PathNode
{
	private bool _namesRead;
	private ConstrainedNames? _names;
	private GeneralName[]? _sortedAlternativeNames;

	public PathNode(Certificate certificate, PathRole role, int index, TrustAnchorEntry? anchor = null)
	{
		Certificate = certificate;
		Role = role;
		Index = index;
		Anchor = anchor;
		SelfIssued = DistinguishedName.AreEqual(certificate.Issuer, certificate.Subject);
		DecodedExtensions decoded = certificate.DecodedExtensions;
		AuthorityKeyIdentifier = decoded.AuthorityKeyIdentifier.Value?.KeyIdentifier;
		SubjectKeyIdentifier = decoded.SubjectKeyIdentifier.Value;
		PathLengthConstraint = role is PathRole.Leaf ? null : decoded.BasicConstraints.Value?.PathLengthConstraint;
		NameConstraints = role is PathRole.Leaf ? null : decoded.NameConstraints.Value;
	}

	public Certificate Certificate { get; }

	public PathRole Role { get; }

	// Unique within the validation, for the caches of pairs, but for the certificate of a trust anchor, whose two nodes share it.
	public int Index { get; }

	// The trust anchor that the certificate is, as the peer's certificate may be too, byte for byte.
	public TrustAnchorEntry? Anchor { get; }

	// RFC 5280, Sec. 6.1: the issuer and the subject are the same name, by the rules of Sec. 7.1 rather than byte for byte, as a CA that rolls over its key may encode its name anew.
	// Names that the exact comparison of DistinguishedName cannot find the same are not.
	public bool SelfIssued { get; }

	public ReadOnlyMemory<byte>? AuthorityKeyIdentifier { get; }

	public ReadOnlyMemory<byte>? SubjectKeyIdentifier { get; }

	public int? PathLengthConstraint { get; }

	public NameConstraints? NameConstraints { get; }

	public List<PathProblem>? Problems { get; set; }

	public ISignatureKey? Key { get; set; }

	public PathNode[]? Candidates { get; set; }

	// Of a trust anchor's node, the node of its certificate as an intermediate one, which CertificatePathSearch.AddCopy creates with the same index.
	public PathNode? IntermediateCopy { get; set; }

	// Of that intermediate node, or of the peer's certificate that is a trust anchor once it is no longer taken as one, the trust anchor whose certificate it is, whose key it borrows.
	public TrustAnchorEntry? CopyOf { get; init; }

	// Whether a search has pushed the node onto its path.
	public bool Followed { get; set; }

	public long PairWith(PathNode other)
	{
		return (long)Index << 32 | (uint)other.Index;
	}

	// The set of the subject alternative names, in the order of CompareNames and each once, for loop detection; empty if the extension is absent or does not decode.
	public GeneralName[] GetSortedAlternativeNames()
	{
		if (_sortedAlternativeNames is null)
		{
			GeneralName[] names = [.. (Certificate.DecodedExtensions.SubjectAlternativeName.Value?.Names ?? []).Select(Normalize)];
			Array.Sort(names, CompareNames);
			int count = 0;

			foreach (GeneralName name in names)
			{
				if (count is 0 || CompareNames(names[count - 1], name) is not 0)
				{
					names[count++] = name;
				}
			}

			Array.Resize(ref names, count);
			_sortedAlternativeNames = names;
		}

		return _sortedAlternativeNames;
	}

	// A name in the form that the rules of RFC 5280, Secs. 7.2, 7.4 and 7.5, compare byte for byte: a dNSName, the domain of an rfc822Name, and the scheme and host of a URI ignore the case of ASCII letters.
	private static GeneralName Normalize(GeneralName name)
	{
		ReadOnlyMemory<byte> value = name.Value;

		return name.Type switch
		{
			GeneralNameType.DnsName => name with { Value = ToLower(value, 0) },
			GeneralNameType.Rfc822Name => name with { Value = ToLower(value, value.Span.LastIndexOf((byte)'@') + 1) },
			GeneralNameType.UniformResourceIdentifier => name with { Value = NormalizeCase(value) },
			_ => name
		};

		static ReadOnlyMemory<byte> ToLower(ReadOnlyMemory<byte> value, int start)
		{
			if (!value.Span.Slice(start).ContainsAnyInRange((byte)'A', (byte)'Z'))
			{
				return value;
			}

			byte[] lower = value.ToArray();
			Ascii.ToLowerInPlace(lower.AsSpan(start), out _);
			return lower;
		}

		// RFC 3986, Sec. 6.2.2.1: the scheme, the host and the hexadecimal digits of percent-encodings ignore case; nothing else is normalized, as what else is equivalent depends on the scheme.
		static ReadOnlyMemory<byte> NormalizeCase(ReadOnlyMemory<byte> value)
		{
			if (!value.Span.ContainsAnyInRange((byte)'A', (byte)'Z') && !value.Span.Contains((byte)'%'))
			{
				return value;
			}

			byte[] uri = value.ToArray();
			int colon = uri.AsSpan().IndexOf((byte)':');

			if (colon > 0)
			{
				Ascii.ToLowerInPlace(uri.AsSpan(0, colon), out _);

				if (uri.AsSpan(colon + 1).StartsWith("//"u8))
				{
					Span<byte> authority = uri.AsSpan(colon + 3);
					int end = authority.IndexOfAny("/?#"u8);
					authority = end >= 0 ? authority[..end] : authority;
					Ascii.ToLowerInPlace(authority[(authority.LastIndexOf((byte)'@') + 1)..], out _);
				}
			}

			for (int i = 0; i < uri.Length - 2; ++i)
			{
				if (uri[i] is (byte)'%')
				{
					Ascii.ToUpperInPlace(uri.AsSpan(i + 1, 2), out _);
				}
			}

			return uri;
		}
	}

	public static int CompareNames(GeneralName first, GeneralName second)
	{
		return first.Type != second.Type ? first.Type.CompareTo(second.Type) : first.Value.Span.SequenceCompareTo(second.Value.Span);
	}

	// The names that name constraints apply to, or null if the subject alternative name extension does not decode.
	public ConstrainedNames? GetNames()
	{
		if (!_namesRead)
		{
			DecodedExtension<SubjectAlternativeName> alternativeName = Certificate.DecodedExtensions.SubjectAlternativeName;
			_names = alternativeName.Error is null ? ConstrainedNames.Create(Certificate, alternativeName.Value) : null;
			_namesRead = true;
		}

		return _names;
	}
}

// A reason why a certification path is not acceptable.
// Text is a composite format string whose argument {0} describes Subject and {1} Other, and whose other braces are doubled.
internal readonly record struct PathProblem(CertificateValidationError Error, string Text, PathNode? Subject = null, PathNode? Other = null)
{
	// Text to put in Text, the composite format string: escaped as EscapeText does, with its braces doubled.
	public static string Escape(string value)
	{
		return EscapeText(value).Replace("{", "{{", StringComparison.Ordinal).Replace("}", "}}", StringComparison.Ordinal);
	}

	// Text from a certificate or the peer, with each control character, line or paragraph separator and unpaired surrogate written as \uXXXX, so that a message is one line that any encoding can write.
	public static string EscapeText(string value)
	{
		StringBuilder? escaped = null;

		for (int i = 0; i < value.Length; ++i)
		{
			char c = value[i];

			if (char.IsHighSurrogate(c) && i + 1 < value.Length && char.IsLowSurrogate(value[i + 1]))
			{
				escaped?.Append(value, i, 2);
				++i;
			}
			else if (char.IsControl(c) || char.IsSurrogate(c) || CharUnicodeInfo.GetUnicodeCategory(c) is UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator)
			{
				escaped ??= new StringBuilder(value, 0, i, value.Length + 8);
				escaped.Append(CultureInfo.InvariantCulture, $"\\u{(int)c:X4}");
			}
			else
			{
				escaped?.Append(c);
			}
		}

		return escaped?.ToString() ?? value;
	}

	public string Format(PathNode[] path)
	{
		string message = string.Format(CultureInfo.InvariantCulture, Text, Describe(Subject, path), Describe(Other, path));
		return message.Length > 0 && char.IsAsciiLetterLower(message[0]) ? char.ToUpperInvariant(message[0]) + message.Substring(1) : message;
	}

	private static string Describe(PathNode? node, PathNode[] path)
	{
		if (node is null)
		{
			return "";
		}

		int position = Array.IndexOf(path, node);
		string description = position switch
		{
			0 => "the peer's certificate",
			_ when node.Role is PathRole.Anchor => "the trust anchor",
			> 0 => $"certificate {position} of the path",
			_ => "a certificate"
		};

		try
		{
			ReadOnlySpan<byte> name = node.Certificate.Subject.Span;
			string subject = TrustAnchorId.TryDecodeName(name, out TrustAnchorId? id) ? id.ToString() : EscapeText(new X500DistinguishedName(name).Name);
			return subject.Length > 0 ? $"{description} ({subject})" : description;
		}
		catch (CryptographicException)
		{
			return description;
		}
	}
}

// A trust anchor of a validator, with the certificate that carries its name and key, TrustAnchor.GetCarrier, and its key, imported once, or why it was not.
internal sealed class TrustAnchorEntry(TrustAnchor trustAnchor, Certificate certificate, ISignatureKey? key, CertificateValidationError importError, string? importMessage, MerkleTreeIssuer? merkleTreeIssuer)
{
	public TrustAnchor TrustAnchor { get; } = trustAnchor;

	public Certificate Certificate { get; } = certificate;

	// Whether the anchor has no certificate, so that its carrier is none of a path.
	public bool IsBare => TrustAnchor.Certificate is null;

	public ISignatureKey? Key { get; } = key;

	public CertificateValidationError ImportError { get; } = importError;

	public string? ImportMessage { get; } = importMessage;

	// What checks the certificates of the anchor if it is a Merkle Tree CA, or null for an anchor whose key does.
	public MerkleTreeIssuer? MerkleTreeIssuer { get; } = merkleTreeIssuer;
}

// Compares byte sequences by their contents, such as encoded names.
internal sealed class ByteMemoryComparer : IEqualityComparer<ReadOnlyMemory<byte>>
{
	public static readonly ByteMemoryComparer Instance = new();

	public bool Equals(ReadOnlyMemory<byte> x, ReadOnlyMemory<byte> y)
	{
		return x.Span.SequenceEqual(y.Span);
	}

	public int GetHashCode(ReadOnlyMemory<byte> obj)
	{
		HashCode hash = new();
		hash.AddBytes(obj.Span);
		return hash.ToHashCode();
	}
}
