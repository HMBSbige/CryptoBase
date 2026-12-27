using System.Runtime.InteropServices;

namespace CryptoBase.X509;

// The retrieval of the issuers that the certificates of one validation lack, from their id-ad-caIssuers URIs (RFC 5280, Sec. 4.2.2.1), and the caching of those that a path verified.
// The search fills DeadEnds.
// It adds what RetrieveAsync returns to its candidates, and gives Keep each path that its strict search returns.
internal sealed class IssuerRetrieval(RetrievalCaches caches, RetrievalBudget budget, HashSet<ReadOnlyMemory<byte>> encodings, DateTimeOffset time)
{
	// The retrievals that gave each certificate, by its encoding, to cache it once a path has used it.
	private Dictionary<ReadOnlyMemory<byte>, List<IssuerSource>>? _sources;

	private HashSet<RetrievalKey>? _triedKeys;

	private List<IssuerRequest>? _cachedRequests;

	// The certificates at which the strict search ended without an issuer, which it fills.
	public List<PathNode> DeadEnds { get; } = [];

	// The certificates that a round adds to the candidates, in order, each new to the validation; empty if the search is not worth repeating.
	// A round goes through its sources until one adds a certificate.
	// First the certificates at which the strict search ended, as a retrieved issuer may be valid where one in the pool is not.
	// Then what the URIs that the cache answered give now, as a kept certificate may be of another key of the same name.
	// Then every known certificate, as a path can fail with no certificate left without an issuer.
	// Last, again what the URIs that the cache answered in the previous source give now.
	public async ValueTask<List<Certificate>> RetrieveAsync(PathNode[] known)
	{
		List<Certificate> added = [];
		bool roundCounted = false;

		for (int source = 0; source < 4 && added.Count is 0; ++source)
		{
			List<IssuerRequest> requests = source switch
			{
				0 => GetRequests(CollectionsMarshal.AsSpan(DeadEnds)),
				1 or 3 => TakeCachedRequests(),
				_ => GetRequests(known)
			};

			if (requests.Count is 0)
			{
				continue;
			}

			if (!roundCounted)
			{
				if (!budget.TryStartIssuerRound())
				{
					return added;
				}

				roundCounted = true;
			}

			await RetrieveAsync(requests, source is 1 or 3 ? null : caches.Issuers, added).ConfigureAwait(false);
		}

		return added;
	}

	// Whether a retrieval gave a certificate, which Keep may keep.
	public bool HasSources => _sources is not null;

	// known are the certificates of the validation, and isSignedBy tells whether the key of a CA of the path verifies one of them, as IssuerCache.Keep describes.
	public void Keep(PathNode[] path, ReadOnlySpan<PathNode> known, Func<PathNode, PathNode, bool> isSignedBy)
	{
		if (_sources is { } sources)
		{
			caches.Issuers.Keep(path, sources, known, isSignedBy, time);
		}
	}

	private async ValueTask RetrieveAsync(List<IssuerRequest> requests, IssuerCache? cache, List<Certificate> added)
	{
		foreach (IssuerRequest request in requests)
		{
			// A kept issuer counts towards the retrieved certificates like any other, as each costs the search a key and its checks.
			// An entry holds only the certificates of a path that its key gave, at most those of one retrieval.
			if (cache is not null && cache.TryGet(request.Key, time, out Certificate[]? cached))
			{
				Add(cached, source: null, added);
				(_cachedRequests ??= []).Add(request);
				continue;
			}

			// Once no retrieved certificate can be added, nothing that follows can, and a retrieval would take what revocation checks may need.
			if (!budget.CanAddIssuer())
			{
				break;
			}

			// A request that the cache answers needs no retrieval, so the next may still be answered.
			if (!budget.CanRetrieveIssuers())
			{
				continue;
			}

			ReadOnlyMemory<byte> data = await budget.GetAsync(request.Uri, RetrievalBudget.MaxCertificateLength).ConfigureAwait(false);

			if (!data.IsEmpty && RetrievedCertificates.Read(data, RetrievalBudget.MaxCertificatesPerRetrieval) is { } certificates)
			{
				Add(certificates, new IssuerSource(request.Key, request.Issuer, request.Uri), added);
			}
		}
	}

	// The URIs of a self-signed certificate, a trust anchor's included, are requested too, as they give the certificates issued to its CA, such as cross-certificates (RFC 5280, Sec. 4.2.2.1).
	// Once the budget has no request left, the URIs that follow are left out, as are those of every later round.
	private List<IssuerRequest> GetRequests(ReadOnlySpan<PathNode> nodes)
	{
		List<IssuerRequest> requests = [];

		foreach (PathNode node in nodes)
		{
			// Only a trust anchor issues a certificate with a proof, so that nothing retrieved could be its issuer.
			if (MerkleTreeProof.IsNamedBy(node.Certificate.SignatureAlgorithm))
			{
				continue;
			}

			IReadOnlyList<string> locations = node.Certificate.DecodedExtensions.AuthorityInformationAccess.Value?.CAIssuersUris ?? [];
			RetrievalKey.IssuerDigest? issuerDigest = null;

			for (int i = 0; i < locations.Count; ++i)
			{
				if (RetrievalBudget.ParseHttpUri(locations[i]) is not { } uri)
				{
					continue;
				}

				RetrievalKey key = (issuerDigest ??= new(node.Certificate.Issuer.Span)).CreateKey(uri);

				if ((_triedKeys ??= []).Contains(key))
				{
					continue;
				}

				if (!budget.TryPrepareIssuerRequest())
				{
					return requests;
				}

				_triedKeys.Add(key);
				requests.Add(new IssuerRequest(uri, key, node.Certificate.Issuer));
			}
		}

		return requests;
	}

	// Each request leaves the list, so that it is retrieved at most once in a validation.
	private List<IssuerRequest> TakeCachedRequests()
	{
		List<IssuerRequest> requests = _cachedRequests ?? [];
		_cachedRequests = null;
		return requests;
	}

	// The source is the retrieval that gave these certificates, null if they come from the cache.
	// A certificate that the validation already has, from the peer or from the cache, still takes the source, so that the entry of a path holds every certificate of it that the URI gives.
	// A validation that lacks one then need not retrieve the URI again.
	private void Add(Certificate[] certificates, IssuerSource? source, List<Certificate> added)
	{
		foreach (Certificate certificate in certificates)
		{
			bool isNew = encodings.Add(certificate.Encoded);

			if (isNew && !budget.TryAddIssuer())
			{
				return;
			}

			if (source is { } value)
			{
				List<IssuerSource> retrievals = CollectionsMarshal.GetValueRefOrAddDefault(_sources ??= [with(ByteMemoryComparer.Instance)], certificate.Encoded, out _) ??= [];

				// A message may hold a certificate twice.
				if (!retrievals.Contains(value))
				{
					retrievals.Add(value);
				}
			}

			if (isNew)
			{
				added.Add(certificate);
			}
		}
	}

	private readonly record struct IssuerRequest(Uri Uri, RetrievalKey Key, ReadOnlyMemory<byte> Issuer);
}
