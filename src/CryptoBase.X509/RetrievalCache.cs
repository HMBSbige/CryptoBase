using System.Diagnostics.CodeAnalysis;
using System.Runtime.InteropServices;

namespace CryptoBase.X509;

// What a validator keeps of what it retrieved, so that a validation need not retrieve it again: issuers and CRLs by the RetrievalKey of the URL and the issuer of the certificate that named it, and OCSP responses by CertID.
// Each holds only what has been verified, so that nobody can fill it or hide the real data behind a bad copy.
internal sealed class RetrievalCaches
{
	public IssuerCache Issuers { get; } = new();

	public RetrievalCache<RetrievalKey, CertificateRevocationList> Crls { get; } = new(64, 64L << 20, EqualityComparer<RetrievalKey>.Default);

	public RetrievalCache<ReadOnlyMemory<byte>, OcspResponse> OcspResponses { get; } = new(4096, 32L << 20, ByteMemoryComparer.Instance);
}

// The retrieval that gave a certificate of a validation: its key, of the issuer's name of the certificates that named the URI, and the URI.
internal readonly record struct IssuerSource(RetrievalKey Key, ReadOnlyMemory<byte> Issuer, Uri Uri);

// The issuers that paths verified, under the keys of the retrievals that gave them.
// It takes paths rather than certificates, so what a URI gives besides the issuer, which anyone on the path of a plain http URI can add to, never enters it.
// That keeps it from filling the room that a later validation needs for the certificates that it retrieves.
// An entry holds the issuers that one path verified for its key.
// The next path to verify one replaces it rather than adding to it, as a CRL that another key of the name signs replaces the one kept.
// What a URI gives may change, and every certificate of an entry is then one that the latest path used.
// A key whose certificates alternate between two issuers of the name costs one retrieval at each change, as it would without the cache.
internal sealed class IssuerCache
{
	// Certificates at a URI change rarely, and each is checked at every use.
	private static readonly TimeSpan Lifetime = TimeSpan.FromHours(1);

	private const int MaxSignatureChecks = 8;

	private readonly RetrievalCache<RetrievalKey, Certificate[]> _entries = new(256, 16L << 20, EqualityComparer<RetrievalKey>.Default);

	public bool TryGet(RetrievalKey key, DateTimeOffset time, [MaybeNullWhen(false)] out Certificate[] issuers)
	{
		return _entries.TryGet(key, time, out issuers);
	}

	// Keeps each certificate of the path that a retrieval gave, from the CA that the URI is for up.
	// A URI that certificates of an issuer's name name gives the certificates issued to that CA (RFC 5280, Sec. 4.2.2.1).
	// They may be the whole chain above, or a certificate of a new key of the name, which the old key issues, with the old key's own.
	// As the strict search returned the path, every check accepted those certificates, and a URI that one of them named would retrieve the same at every validation.
	// A retrieval is kept only if a certificate that vouches for its URI names it under that issuer's name.
	// One of the path vouches, as the path verified it, and so does one off the path that is the CA's: a trust anchor's certificate, which the caller trusts, or one that the CA's key on the path signed, as a self-signed certificate of the CA's name and key is.
	// Those signatures, which the search does not need, are verified at most MaxSignatureChecks times for a path, as the peer may present any number of certificates that name the URI.
	// What any other certificate named says nothing, as the peer chooses its URIs, and what a URI gave below the CA it is for is not of that CA.
	// Each retrieval that gave a certificate, such as a mirror's, keeps it under its own key, in one entry of at most the certificates of one retrieval, whose size is that of the certificates in it.
	public void Keep(PathNode[] path, IReadOnlyDictionary<ReadOnlyMemory<byte>, List<IssuerSource>> sources, ReadOnlySpan<PathNode> known, Func<PathNode, PathNode, bool> isSignedBy, DateTimeOffset time)
	{
		Dictionary<RetrievalKey, List<Certificate>>? verified = null;
		Dictionary<RetrievalKey, int>? positions = null;
		int signatureChecks = MaxSignatureChecks;

		for (int i = 1; i < path.Length; ++i)
		{
			Certificate issuer = path[i].Certificate;

			// The carrier of a trust anchor that is a name and a key alone is no certificate of the path, even if a retrieval gave its encoding.
			if (path[i].Anchor is { IsBare: true } || !sources.TryGetValue(issuer.Encoded, out List<IssuerSource>? retrievals))
			{
				continue;
			}

			foreach (IssuerSource source in retrievals)
			{
				ref int position = ref CollectionsMarshal.GetValueRefOrAddDefault(positions ??= [], source.Key, out bool exists);

				if (!exists)
				{
					position = GetPosition(path, source, known, isSignedBy, ref signatureChecks);
				}

				if (position <= i)
				{
					(CollectionsMarshal.GetValueRefOrAddDefault(verified ??= [], source.Key, out _) ??= []).Add(issuer);
				}
			}
		}

		if (verified is null)
		{
			return;
		}

		foreach ((RetrievalKey key, List<Certificate> issuers) in verified)
		{
			int size = 0;

			foreach (Certificate issuer in issuers)
			{
				size += issuer.Encoded.Length;
			}

			_entries.Add(key, [.. issuers], size, Lifetime, time);
		}
	}

	// The index of the CA on the path that the URI of a retrieval is for, if a certificate vouches for the URI, as Keep describes; int.MaxValue otherwise.
	// That of a certificate of the path is the next, its issuer; that of one signed by a CA of the path is that CA; and that of a trust anchor's certificate the first of the path of its issuer's name.
	private static int GetPosition(PathNode[] path, IssuerSource source, ReadOnlySpan<PathNode> known, Func<PathNode, PathNode, bool> isSignedBy, ref int signatureChecks)
	{
		ReadOnlySpan<byte> issuer = source.Issuer.Span;

		for (int i = 0; i < path.Length - 1; ++i)
		{
			if (path[i].Certificate.Issuer.Span.SequenceEqual(issuer) && Names(path[i], source.Uri))
			{
				return i + 1;
			}
		}

		int first = 1;

		while (first < path.Length && !path[first].Certificate.Subject.Span.SequenceEqual(issuer))
		{
			++first;
		}

		if (first == path.Length)
		{
			return int.MaxValue;
		}

		// Those that only a signature could vouch for are looked at once no trust anchor's certificate does.
		List<PathNode>? signed = null;

		foreach (PathNode node in known)
		{
			if (!node.Certificate.Issuer.Span.SequenceEqual(issuer) || Array.IndexOf(path, node) >= 0)
			{
				continue;
			}

			if (node.Anchor is not null || node.CopyOf is not null)
			{
				if (Names(node, source.Uri))
				{
					return first;
				}
			}
			else if ((signed?.Count ?? 0) < signatureChecks && Names(node, source.Uri))
			{
				(signed ??= []).Add(node);
			}
		}

		foreach (PathNode node in signed ?? [])
		{
			for (int ca = first; ca < path.Length; ++ca)
			{
				if (!path[ca].Certificate.Subject.Span.SequenceEqual(issuer))
				{
					continue;
				}

				if (signatureChecks-- <= 0)
				{
					return int.MaxValue;
				}

				if (isSignedBy(node, path[ca]))
				{
					return ca;
				}
			}
		}

		return int.MaxValue;

		static bool Names(PathNode node, Uri uri)
		{
			foreach (string location in node.Certificate.DecodedExtensions.AuthorityInformationAccess.Value?.CAIssuersUris ?? [])
			{
				if (RetrievalBudget.ParseHttpUri(location)?.AbsoluteUri == uri.AbsoluteUri)
				{
					return true;
				}
			}

			return false;
		}
	}
}

// A cache bounded in entries and bytes, whose entries are valid until a time of the validation that adds them.
// When it is full, the entries that expire first leave first, so no entry that is still valid leaves while an expired one stays.
// Safe for concurrent use.
internal sealed class RetrievalCache<TKey, TValue>(int maxEntries, long maxBytes, IEqualityComparer<TKey> comparer) where TKey : notnull
{
	private readonly Lock _lock = new();
	private readonly Dictionary<TKey, Entry> _entries = new(comparer);
	private long _bytes;

	public bool TryGet(TKey key, DateTimeOffset time, [MaybeNullWhen(false)] out TValue value)
	{
		lock (_lock)
		{
			if (_entries.TryGetValue(key, out Entry? entry))
			{
				if (time < entry.Expires)
				{
					value = entry.Value;
					return true;
				}

				Remove(key, entry);
			}
		}

		value = default;
		return false;
	}

	// As the other Add, for an entry that lasts for lifetime from the time of the validation, or until the last time that DateTimeOffset holds if that comes first.
	// The time comes from the caller's TimeProvider, and an expiry beyond that range would throw once a path had been found.
	public void Add(TKey key, TValue value, int size, TimeSpan lifetime, DateTimeOffset time)
	{
		Debug.Assert(lifetime > TimeSpan.Zero);

		// The difference of two times always fits a TimeSpan.
		DateTimeOffset expires = DateTimeOffset.MaxValue - time > lifetime ? time.ToUniversalTime() + lifetime : DateTimeOffset.MaxValue;
		Add(key, value, size, expires, time);
	}

	// Adds or replaces an entry, unless it has already expired or is too long for the cache.
	public void Add(TKey key, TValue value, int size, DateTimeOffset expires, DateTimeOffset time)
	{
		if (expires <= time || size > maxBytes)
		{
			return;
		}

		lock (_lock)
		{
			if (_entries.TryGetValue(key, out Entry? replaced))
			{
				Remove(key, replaced);
			}

			while (_entries.Count >= maxEntries || _bytes + size > maxBytes)
			{
				RemoveFirstToExpire();
			}

			_entries.Add(key, new Entry(value, size, expires));
			_bytes += size;
		}
	}

	private void Remove(TKey key, Entry entry)
	{
		_entries.Remove(key);
		_bytes -= entry.Size;
	}

	private void RemoveFirstToExpire()
	{
		(TKey Key, Entry Entry)? first = null;

		foreach (KeyValuePair<TKey, Entry> pair in _entries)
		{
			if (first is not { } current || pair.Value.Expires < current.Entry.Expires)
			{
				first = (pair.Key, pair.Value);
			}
		}

		if (first is { } oldest)
		{
			Remove(oldest.Key, oldest.Entry);
		}
	}

	private sealed record Entry(TValue Value, int Size, DateTimeOffset Expires);
}
