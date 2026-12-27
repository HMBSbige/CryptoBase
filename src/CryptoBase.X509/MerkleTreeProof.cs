using CryptoBase.Hashes;
using CryptoBase.Hashes.Sha2;
using CryptoBase.Internal;

namespace CryptoBase.X509;

// An MTCProof (draft-ietf-plants-merkle-tree-certs-09, Sec. 6.2), which a certificate that a Merkle Tree CA issued has in place of a signature:
// struct { MTCLogEntryExtension extensions<0..2^16-1>; uint48 start; uint48 end; opaque inclusion_proof<0..2^16-1>; Cosignature signatures<0..2^24-1>; } MTCProof.
// Reading it checks the encoding alone: that [Start, End) is a subtree with the entry in it, and InclusionProof a whole number of hashes, is for MerkleTree.TryEvaluateInclusionProof to check.
// The members are slices of the memory of the certificate, and the instance is immutable.
internal sealed class MerkleTreeProof
{
	// The most bytes that an MTCLogEntry has (Sec. 5.2.1).
	private const int MaxEntryLength = ushort.MaxValue;

	// The MTCLogEntryType tbs_cert_entry (Sec. 5.2.1).
	private static readonly byte[] TbsCertEntry = [0x00, 0x01];

	// The AlgorithmIdentifier of id-alg-mtcProof, 1.3.6.1.5.5.7.6.67, which has no parameters (Sec. 6.2).
	private static ReadOnlySpan<byte> MtcProofAlgorithm => [0x30, 0x0A, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x43];

	// The extensions with the length before them, as the log entry has them too.
	private readonly ReadOnlyMemory<byte> _extensions;

	private MerkleTreeProof(ReadOnlyMemory<byte> source)
	{
		TlsReader proof = new(source);
		ReadOnlyMemory<byte> extensions = proof.ReadVector16();
		CheckExtensions(extensions);
		_extensions = source.Slice(0, sizeof(ushort) + extensions.Length);
		Start = proof.ReadUInt48();
		End = proof.ReadUInt48();
		InclusionProof = proof.ReadVector16();
		Cosignatures = ReadCosignatures(proof.ReadVector24());
		proof.ThrowIfNotEmpty();

		// Reading them checks them.
		foreach (MerkleTreeCosignature _ in Cosignatures)
		{
		}
	}

	// The subtree [Start, End) that holds the entry of the certificate.
	public ulong Start { get; }

	public ulong End { get; }

	// The hashes of the inclusion proof of the entry in the subtree, one after another.
	public ReadOnlyMemory<byte> InclusionProof { get; }

	// The signatures of the subtree, in the order that TrustAnchorId.Compare gives the IDs of their cosigners, each once.
	// A peer chooses how many there are, so none of them is kept: each enumeration reads them again.
	public IEnumerable<MerkleTreeCosignature> Cosignatures { get; }

	// Whether the signature algorithm of a certificate is the one that makes its signature value an MTCProof.
	// Certificate requires the signature field of the TBSCertificate to be the same.
	public static bool IsNamedBy(AlgorithmIdentifier signatureAlgorithm)
	{
		return signatureAlgorithm.Encoded.Span.SequenceEqual(MtcProofAlgorithm);
	}

	// AsnContentException for a value that is not an MTCProof whole.
	public static MerkleTreeProof Read(ReadOnlyMemory<byte> source)
	{
		return new MerkleTreeProof(source);
	}

	// The hash of the log entry of the certificate that has the proof (Sec. 7.2, steps 7 to 9), from the DER of its TBSCertificate as it was received, or false if the entry would have more than 65535 bytes (Sec. 5.2.1).
	public bool TryHashEntry(Certificate certificate, Span<byte> entryHash)
	{
		DerReader tbs = DerReader.ReadSoleSequence(certificate.TbsCertificate);
		ReadOnlyMemory<byte> version = tbs.PeekTagIs(Certificate.VersionTag) ? tbs.ReadEncodedValue() : default;

		// The entry has no serial number, which determines the index that the proof is evaluated for, and no signature field, for which one value alone is valid (Sec. 12.6).
		tbs.ReadEncodedValue();
		tbs.ReadEncodedValue();
		ReadOnlyMemory<byte> issuer = tbs.ReadEncodedValue();
		ReadOnlyMemory<byte> validity = tbs.ReadEncodedValue();
		ReadOnlyMemory<byte> subject = tbs.ReadEncodedValue();
		DerReader publicKeyInfo = tbs.ReadSequence(out ReadOnlyMemory<byte> encodedPublicKeyInfo);
		ReadOnlyMemory<byte> publicKeyAlgorithm = publicKeyInfo.ReadEncodedValue();

		ReadOnlySpan<ReadOnlyMemory<byte>> prefix = [_extensions, TbsCertEntry, version, issuer, validity, subject, publicKeyAlgorithm];
		ReadOnlySpan<byte> suffix = tbs.GetRemaining().Span;
		const int publicKeyInfoHashLength = 2 + SHA256.HashSizeInBytes;
		long length = publicKeyInfoHashLength + (long)suffix.Length;

		foreach (ReadOnlyMemory<byte> field in prefix)
		{
			length += field.Length;
		}

		if (length > MaxEntryLength)
		{
			return false;
		}

		// The hash of a leaf is that of 0x00 and its entry (RFC 9162, Sec. 2.1.1).
		int size = 1 + (int)length;
		using CryptoBuffer<byte> input = CryptoBuffer<byte>.ShouldUsePool(size) ? new(size) : new(stackalloc byte[size]);
		input.Span[0] = 0x00;
		Span<byte> remaining = input.Span.Slice(1);

		foreach (ReadOnlyMemory<byte> field in prefix)
		{
			field.Span.CopyTo(remaining);
			remaining = remaining.Slice(field.Length);
		}

		// subjectPublicKeyInfoHash, an OCTET STRING.
		remaining[0] = 0x04;
		remaining[1] = SHA256.HashSizeInBytes;
		PreferredHash.HashData<Sha256Core>(encodedPublicKeyInfo.Span, remaining.Slice(2));
		suffix.CopyTo(remaining.Slice(publicKeyInfoHashLength));
		PreferredHash.HashData<Sha256Core>(input.Span, entryHash);
		return true;
	}

	// struct { MTCLogEntryExtensionType extension_type; opaque extension_data<0..2^16-1>; } MTCLogEntryExtension, in ascending order of the types, each once (Sec. 5.2.1).
	// The draft defines no type, and a relying party ignores those that it does not know (Sec. 12.5).
	private static void CheckExtensions(ReadOnlyMemory<byte> source)
	{
		TlsReader extensions = new(source);
		int previous = -1;

		while (extensions.HasData)
		{
			int type = extensions.ReadUInt16();
			extensions.ReadVector16();

			if (type <= previous)
			{
				throw new AsnContentException("The types of the log entry extensions are not in ascending order.");
			}

			previous = type;
		}
	}

	private static IEnumerable<MerkleTreeCosignature> ReadCosignatures(ReadOnlyMemory<byte> source)
	{
		TlsReader signatures = new(source);
		ReadOnlyMemory<byte> previous = default;

		while (signatures.HasData)
		{
			MerkleTreeCosignature cosignature = new(signatures.ReadVector8(), signatures.ReadVector16());

			// This refuses an empty ID too: it comes after none, not even after the empty one that the first is compared with.
			if (TrustAnchorId.Compare(cosignature.CosignerId.Span, previous.Span) <= 0)
			{
				throw new AsnContentException("The IDs of the cosigners are not in ascending order, or one is empty.");
			}

			previous = cosignature.CosignerId;
			yield return cosignature;
		}
	}
}

// struct { TrustAnchorID cosigner_id; opaque signature<0..2^16-1>; } Cosignature.
// The ID has 1 to 255 bytes, which need not be a trust anchor ID: a CA may add cosigners that do not exist (Sec. 6.2), and a relying party ignores those that it does not know (Sec. 7.2).
internal readonly record struct MerkleTreeCosignature(ReadOnlyMemory<byte> CosignerId, ReadOnlyMemory<byte> Signature);
