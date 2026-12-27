using System.Text;

namespace CryptoBase.X509;

// A cosigner with its key as a validator imported it, null if it could not: one of a cosigner policy, or the CA, whose ID as a cosigner is its own (draft-ietf-plants-merkle-tree-certs-09, Sec. 5.4).
// The validator owns the key.
internal sealed class MerkleTreeCosignerKey(TrustAnchorId id, SubjectPublicKeyInfo publicKeyInfo, SignatureAlgorithm signatureAlgorithm, ISignatureKey? key)
{
	private static ReadOnlySpan<byte> Label => "subtree/v1\n\0"u8;
	private static ReadOnlySpan<byte> NamePrefix => "oid/1.3.6.1.4.1."u8;

	public TrustAnchorId Id { get; } = id;

	public SubjectPublicKeyInfo PublicKeyInfo { get; } = publicKeyInfo;

	public SignatureAlgorithm SignatureAlgorithm { get; } = signatureAlgorithm;

	public ISignatureKey? Key { get; } = key;

	// Why no signature of the cosigner counts under the policy, or null: its algorithm or its key is refused, or the key cannot verify with the algorithm.
	// The reason is worded to follow the name of the cosigner.
	public CertificateValidationError? Check(CertificateAlgorithmPolicy policy, out string? reason)
	{
		if (policy.CheckPublicKey(PublicKeyInfo, out reason) is { } keyError)
		{
			return keyError;
		}

		if (policy.CheckSignatureAlgorithm(AlgorithmIdentifier.FromSignatureAlgorithm(SignatureAlgorithm)) is { } algorithmError)
		{
			reason = $"signs with {SignatureAlgorithm}, which the policy refuses";
			return algorithmError;
		}

		if (Key is null)
		{
			reason = "has a key that the validator cannot import";
			return CertificateValidationError.UnsupportedAlgorithm;
		}

		if (!Key.Supports(SignatureAlgorithm))
		{
			reason = $"has a key that cannot sign with {SignatureAlgorithm}";
			return CertificateValidationError.UnsupportedAlgorithm;
		}

		return null;
	}

	// Whether the signature is one of the cosigner over the CosignedSubtree (Sec. 5.3.1) of the subtree [start, end) of the log and the timestamp.
	// False for a key that Check refuses because it cannot verify with the algorithm.
	public bool Verify(TrustAnchorId logId, ulong timestamp, ulong start, ulong end, ReadOnlySpan<byte> subtreeHash, ReadOnlySpan<byte> signature)
	{
		if (Key is null || !Key.Supports(SignatureAlgorithm))
		{
			return false;
		}

		// CosignedSubtree: label, cosigner_name, timestamp, log_origin, start, end, subtree_hash.
		int maxNameLength = 1 + NamePrefix.Length + TrustAnchorId.MaxTextLength;
		Span<byte> data = stackalloc byte[Label.Length + 2 * maxNameLength + 3 * sizeof(ulong) + MerkleTree.HashSize];
		Label.CopyTo(data);
		int offset = Label.Length;
		offset += WriteName(Id, data.Slice(offset));
		BinaryPrimitives.WriteUInt64BigEndian(data.Slice(offset), timestamp);
		offset += sizeof(ulong);
		offset += WriteName(logId, data.Slice(offset));
		BinaryPrimitives.WriteUInt64BigEndian(data.Slice(offset), start);
		BinaryPrimitives.WriteUInt64BigEndian(data.Slice(offset + sizeof(ulong)), end);
		offset += 2 * sizeof(ulong);
		subtreeHash.CopyTo(data.Slice(offset));
		return Key.Verify(SignatureAlgorithm, data.Slice(0, offset + subtreeHash.Length), signature);
	}

	// The ID as a whole object identifier after "oid/", with the length before it.
	// An ID of 32 bytes has at most 127 characters in dotted decimal, so that the length always fits in its byte.
	private static int WriteName(TrustAnchorId id, Span<byte> destination)
	{
		ReadOnlySpan<char> text = id.Format(stackalloc char[TrustAnchorId.MaxTextLength]);
		int length = NamePrefix.Length + text.Length;
		destination[0] = (byte)length;
		NamePrefix.CopyTo(destination.Slice(1));
		Encoding.ASCII.GetBytes(text, destination.Slice(1 + NamePrefix.Length));
		return 1 + length;
	}
}
