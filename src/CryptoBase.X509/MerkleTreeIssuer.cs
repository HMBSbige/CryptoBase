using CryptoBase.Internal;

namespace CryptoBase.X509;

// A Merkle Tree CA that a validator trusts, with the keys of its cosigners: it checks what takes the place of a signature in the certificates of the CA (draft-ietf-plants-merkle-tree-certs-09, Sec. 7.2), and whether the cosigners that signed something meet the policy of the CA (Sec. 7.3).
// The instance is immutable, and is used concurrently.
internal sealed class MerkleTreeIssuer(MerkleTreeAuthority authority, MerkleTreeCosignerKey authorityKey, IEnumerable<MerkleTreeCosignerKey> cosignerKeys)
{
	// The keys of the CA and of its cosigners by their IDs, no two of which are the same, as MerkleTreeCosignerPolicy and MerkleTreeAuthority require.
	private readonly Dictionary<ReadOnlyMemory<byte>, MerkleTreeCosignerKey> _keys = cosignerKeys.Prepend(authorityKey).ToDictionary(static key => key.Id.Encoded, ByteMemoryComparer.Instance);

	public MerkleTreeAuthority Authority { get; } = authority;

	// Why nothing that the CA issues verifies under the policy, or null: the key or the algorithm of the CA, or too few operators of cosigners whose key and algorithm the policy accepts.
	// {0} of the text is the CA.
	public PathProblem? CheckCosigners(CertificateAlgorithmPolicy policy)
	{
		if (CheckAuthorityKey(policy, out string? reason) is { } error)
		{
			return new PathProblem(error, "{0} " + reason + ".");
		}

		PathProblem? problem = null;

		foreach (MerkleTreeCosigner cosigner in Authority.Cosigners)
		{
			if (_keys[cosigner.Id.Encoded].Check(policy, out reason) is { } cosignerError)
			{
				problem ??= new PathProblem(cosignerError, $"{{0}} requires signatures of cosigners of {Authority.CosignerPolicy.RequiredOperators} other operators, and the validator accepts those of fewer: the cosigner {cosigner.Id} {reason}.");
			}
		}

		// The policy of the CA requires no more operators than it has, so that there are enough if none of their cosigners is refused.
		return problem is not null && FindMissingSignatures(policy, static _ => true) is not null ? problem : null;
	}

	// The problem of the proof in the certificate, whose issuer is the CA by name, or null if the CA issued it (Sec. 7.2).
	// The subtree of the proof is a trusted one of the landmarks, whose hash alone decides then, or needs the signatures of the cosigners.
	// {0} of the text is the certificate, and {1} the CA.
	public PathProblem? CheckCertificate(Certificate certificate, MerkleTreeLandmarks landmarks, DateTimeOffset time, CertificateAlgorithmPolicy policy)
	{
		if (!MerkleTreeProof.IsNamedBy(certificate.SignatureAlgorithm))
		{
			return Invalid("{1} is a Merkle Tree CA, but the signature algorithm of {0} is not id-alg-mtcProof without parameters.");
		}

		MerkleTreeProof proof;

		try
		{
			proof = MerkleTreeProof.Read(certificate.Signature);
		}
		catch (AsnContentException)
		{
			return new PathProblem(CertificateValidationError.Malformed, "The signature value of {0} is not an MTCProof.");
		}

		if (!MerkleTreeAuthority.TryReadSerialNumber(certificate.SerialNumber.Span, out ulong serialNumber))
		{
			return Invalid("The serial number of {0} is not that of an entry of a log of {1}.");
		}

		if (Authority.IsRevoked(serialNumber))
		{
			return new PathProblem(CertificateValidationError.Revoked, "The serial number of {0} is in a range that is revoked for {1}.");
		}

		int logNumber = (int)(serialNumber >> MerkleTreeAuthority.IndexBits);
		ulong index = serialNumber & MerkleTreeAuthority.MaxTreeSize;

		if (Authority.FindLogId(logNumber) is not { } logId)
		{
			return Invalid($"The serial number of {{0}} is one of log {logNumber} of {{1}}, whose ID would be longer than {TrustAnchorId.MaxLength} bytes.");
		}

		InlineArray32<byte> hash = default;

		if (!proof.TryHashEntry(certificate, hash))
		{
			return Invalid("The log entry of {0} would be longer than 65535 bytes.");
		}

		if (!MerkleTree.TryEvaluateInclusionProof(index, hash, proof.Start, proof.End, proof.InclusionProof.Span, hash))
		{
			return Invalid($"The inclusion proof of {{0}} does not evaluate for entry {index} in the interval [{proof.Start}, {proof.End}).");
		}

		// A subtree that is trusted with another hash is not saved by signatures: the CA would have two views of its log.
		if (landmarks.TryGetSubtree(Authority.Id, logNumber, proof.Start, proof.End, time, out ReadOnlyMemory<byte> trustedHash))
		{
			return trustedHash.Span.SequenceEqual(hash) ? null : Invalid($"The inclusion proof of {{0}} does not lead to the hash with which the subtree [{proof.Start}, {proof.End}) of log {logNumber} of {{1}} is trusted.");
		}

		return FindMissingSignatures(policy, logId, proof, hash) is { } missing ? Invalid($"The subtree [{proof.Start}, {proof.End}) of log {logNumber} of {{1}}, in which {{0}} is proven, is not one of an active landmark that the validator knows, and has {missing}.") : null;

		static PathProblem Invalid(string text)
		{
			return new PathProblem(CertificateValidationError.InvalidSignature, text);
		}
	}

	private string? FindMissingSignatures(CertificateAlgorithmPolicy policy, TrustAnchorId logId, MerkleTreeProof proof, InlineArray32<byte> subtreeHash)
	{
		// The peer chooses how many cosigners the proof names, so only the signatures of the CA and of its cosigners are kept.
		Dictionary<MerkleTreeCosignerKey, ReadOnlyMemory<byte>> signatures = [];

		foreach (MerkleTreeCosignature cosignature in proof.Cosignatures)
		{
			if (_keys.TryGetValue(cosignature.CosignerId, out MerkleTreeCosignerKey? key))
			{
				signatures.Add(key, cosignature.Signature);
			}
		}

		return FindMissingSignatures(policy, HasSigned);

		// The signatures in a certificate have no timestamp, which the signed structure has as 0.
		bool HasSigned(MerkleTreeCosignerKey key)
		{
			return signatures.TryGetValue(key, out ReadOnlyMemory<byte> signature) && key.Verify(logId, 0, proof.Start, proof.End, subtreeHash, signature.Span);
		}
	}

	// What a statement lacks of the signatures that the policy of the CA requires, worded to follow "has", or null if it has them: that of the CA, and that of a cosigner of each of enough other operators.
	// hasSigned tells whether a cosigner has a valid signature of the statement; it is asked for the CA first, for each cosigner at most once, for none that the policy refuses, and no longer than the answer matters.
	public string? FindMissingSignatures(CertificateAlgorithmPolicy policy, Func<MerkleTreeCosignerKey, bool> hasSigned)
	{
		if (CheckAuthorityKey(policy, out _) is not null || !hasSigned(authorityKey))
		{
			return "no valid signature of the CA";
		}

		int required = Authority.CosignerPolicy.RequiredOperators;
		HashSet<string> operators = new(MerkleTreeCosigner.OperatorNameComparer);

		foreach (MerkleTreeCosigner cosigner in Authority.Cosigners)
		{
			MerkleTreeCosignerKey key = _keys[cosigner.Id.Encoded];

			if (operators.Count < required && !operators.Contains(cosigner.OperatorName) && key.Check(policy, out _) is null && hasSigned(key))
			{
				operators.Add(cosigner.OperatorName);
			}
		}

		return operators.Count < required ? $"valid signatures of cosigners of only {operators.Count} of the {required} other operators that the policy of the CA requires" : null;
	}

	// Why no signature of the CA counts under the policy, or null, as MerkleTreeCosignerKey.Check has it.
	// The CA issues certificates, which its cosigners do not, so its key is also held to the types that the policy accepts of an issuer.
	private CertificateValidationError? CheckAuthorityKey(CertificateAlgorithmPolicy policy, out string? reason)
	{
		if (authorityKey.Check(policy, out reason) is { } error)
		{
			return error;
		}

		PublicKeyAlgorithm algorithm = authorityKey.PublicKeyInfo.KeyAlgorithm;

		if (!policy.AcceptsIssuerKey(algorithm))
		{
			reason = $"has a key of the type {algorithm}, which the policy does not accept of an issuer";
			return CertificateValidationError.WeakAlgorithm;
		}

		return null;
	}
}
