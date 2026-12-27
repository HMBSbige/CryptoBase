using System.Collections.Immutable;

namespace CryptoBase.X509;

/// <summary>
/// Represents which cosigners must have signed what a Merkle Tree CA issues for a validator to trust it (draft-ietf-plants-merkle-tree-certs-09, Sec. 7.3): always the CA, and, for transparency, other cosigners of a number of independent operators.
/// </summary>
/// <remarks>
/// <para>
/// The signature of the CA makes a certificate authentic.
/// It does not show that others can see the certificate, as a CA that misbehaves may present another log to its victims than to everyone else, or keep entries back.
/// The signature of a cosigner that checks that the log only grows, such as a witness, is evidence against the former, and that of one that also serves a copy of the log, such as a mirror, against both.
/// Which cosigners to rely on, and how many, is the decision of the caller; the package has no list of them.
/// </para>
/// <para>
/// Instances are immutable, so they may be used concurrently.
/// </para>
/// </remarks>
public sealed class MerkleTreeCosignerPolicy
{
	/// <summary>
	/// Initializes a policy that requires the signatures of the CA and of cosigners that a number of other operators run.
	/// </summary>
	/// <remarks>
	/// The operators are counted, not the cosigners: any number of cosigners of one operator count once, and those of the operator of the CA, <see cref="MerkleTreeAuthority.OperatorName" />, not at all.
	/// So one policy serves any number of CAs, those whose operators run some of its cosigners included.
	/// </remarks>
	/// <param name="cosigners">The cosigners on which the caller relies; the policy holds a copy of the collection.</param>
	/// <param name="requiredOperators">How many operators other than that of the CA must each have a valid signature of one of their cosigners, at least 1.</param>
	/// <exception cref="ArgumentNullException"><paramref name="cosigners" /> is <see langword="null" />.</exception>
	/// <exception cref="ArgumentException"><paramref name="cosigners" /> holds <see langword="null" />, or two cosigners with one ID or one key.</exception>
	/// <exception cref="ArgumentOutOfRangeException"><paramref name="requiredOperators" /> is less than 1.</exception>
	public MerkleTreeCosignerPolicy(IEnumerable<MerkleTreeCosigner> cosigners, int requiredOperators)
	{
		ArgumentNullException.ThrowIfNull(cosigners);
		ArgumentOutOfRangeException.ThrowIfLessThan(requiredOperators, 1);

		HashSet<TrustAnchorId> ids = [];
		HashSet<ReadOnlyMemory<byte>> keys = new(ByteMemoryComparer.Instance);
		ImmutableArray<MerkleTreeCosigner> copy = [.. cosigners];

		foreach (MerkleTreeCosigner? cosigner in copy)
		{
			if (cosigner is null)
			{
				throw new ArgumentException("The cosigners include null.", nameof(cosigners));
			}

			if (!ids.Add(cosigner.Id))
			{
				throw new ArgumentException($"Two cosigners have the ID {cosigner.Id}.", nameof(cosigners));
			}

			if (!keys.Add(cosigner.PublicKeyInfo.PublicKey))
			{
				throw new ArgumentException($"The cosigner {cosigner.Id} has the key of another one.", nameof(cosigners));
			}
		}

		Cosigners = copy;
		RequiredOperators = requiredOperators;
	}

	private MerkleTreeCosignerPolicy()
	{
		Cosigners = [];
	}

	/// <summary>
	/// Gets the policy that requires the signature of the CA alone.
	/// </summary>
	/// <remarks>
	/// It suits a CA of which the caller requires no transparency, such as one of its own organization: nothing then shows that anyone but the peer has seen a certificate.
	/// </remarks>
	public static MerkleTreeCosignerPolicy AuthorityOnly { get; } = new();

	/// <summary>
	/// Gets the cosigners on which the caller relies; empty for <see cref="AuthorityOnly" />.
	/// </summary>
	public IReadOnlyList<MerkleTreeCosigner> Cosigners { get; }

	/// <summary>
	/// Gets how many operators other than that of the CA must have signed; 0 for <see cref="AuthorityOnly" />.
	/// </summary>
	public int RequiredOperators { get; }
}
