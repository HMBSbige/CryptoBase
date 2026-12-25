using CryptoBase.Hashes;
using CryptoBase.Hashes.Sha2;
using CryptoBase.Internal;
using System.Runtime.InteropServices;

namespace CryptoBase.X509;

// The key of what a URI gives the certificates of one issuer, in a validation and in the caches.
// Another CA can name the same URI, and what it was answered must not stand in for what the certificates of this issuer find there.
// It is the SHA-256 digest of the digest of the issuer's name followed by the URI, so that its size depends on neither, as the peer chooses both.
// The fixed-length digest of the name keeps the two apart, so a collision, which would let one CA's answer stand for another's, is as hard to find as one of SHA-256.
internal readonly record struct RetrievalKey(UInt128 First, UInt128 Second)
{
	private RetrievalKey(ReadOnlySpan<byte> digest) : this(BinaryPrimitives.ReadUInt128LittleEndian(digest), BinaryPrimitives.ReadUInt128LittleEndian(digest.Slice(16)))
	{
	}

	// The URIs of one certificate share this digest, including across asynchronous retrievals.
	public readonly struct IssuerDigest
	{
		private readonly InlineArray32<byte> _digest;

		public IssuerDigest(ReadOnlySpan<byte> issuer)
		{
			PreferredHash.HashData<Sha256Core>(issuer, _digest);
		}

		public RetrievalKey CreateKey(Uri uri)
		{
			ReadOnlySpan<byte> digest = _digest;
			ReadOnlySpan<byte> text = MemoryMarshal.AsBytes(uri.AbsoluteUri.AsSpan());
			int length = digest.Length + text.Length;
			using CryptoBuffer<byte> input = CryptoBuffer<byte>.ShouldUsePool(length) ? new(length) : new(stackalloc byte[length]);
			digest.CopyTo(input.Span);
			text.CopyTo(input.Span.Slice(digest.Length));
			PreferredHash.HashData<Sha256Core>(input.Span, input.Span);
			return new RetrievalKey(input.Span);
		}
	}
}
