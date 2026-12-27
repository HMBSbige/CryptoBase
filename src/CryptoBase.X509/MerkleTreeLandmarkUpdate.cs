using System.Collections.Immutable;
using System.Runtime.CompilerServices;

namespace CryptoBase.X509;

/// <summary>
/// Represents landmarks of an issuance log of a Merkle Tree CA with the evidence that the cosigners of the CA saw the entries up to them (draft-ietf-plants-merkle-tree-certs-09, Sec. 7.4), from which <see cref="TrustAnchorCertificateValidator.TryUpdateLandmarks" /> learns the subtrees that landmark-relative certificates are proven in.
/// </summary>
/// <remarks>
/// <para>
/// The caller collects the parts, from the CA, from the cosigners or from a service of its own, and may store them; none of them is trusted before a validator has verified them.
/// The landmarks are signed by no one: a wrong number, size or expiration cannot make a validator accept what the CA did not certify, but the validator then refuses the right ones that contradict it, so they should come from a source that the caller trusts.
/// </para>
/// <para>
/// The first landmark only tells where the entries of the second one begin; an update does not make its subtrees trusted, so one with a single landmark brings none.
/// It is landmark 0, one that has expired, or one that the validator has already, so that an update has every active landmark of the log, or those after one that the validator has.
/// The last landmark may be earlier than the latest one of the log, such as while the cosigners have signed no checkpoint that is as late; a log without an active landmark needs no update.
/// A validator takes at most 2048 active landmarks of a CA, over all of its logs, and leaves out the newest beyond them.
/// </para>
/// <para>
/// The constructor checks the form of the parts alone.
/// </para>
/// </remarks>
public sealed class MerkleTreeLandmarkUpdate
{
	private readonly Dictionary<TrustAnchorId, MerkleTreeCheckpointSignature> _signatures = [];
	private readonly Dictionary<(ulong Start, ulong End), MerkleTreeSubtree> _subtrees = [];

	/// <summary>
	/// Initializes an update of the landmarks of a log.
	/// </summary>
	/// <param name="authorityId">The ID of the CA.</param>
	/// <param name="logNumber">The number of the log, 1 to 65535.</param>
	/// <param name="landmarks">The landmarks of the log, at least one, consecutive and in order, of which the first is only the one before the others; the instance holds a copy of the collection.</param>
	/// <param name="checkpoint">The reference checkpoint: one of the log at the last of <paramref name="landmarks" /> or later.</param>
	/// <param name="signatures">The signatures that show that cosigners saw <paramref name="checkpoint" />, at most one of each cosigner, among them that of the CA, whose ID as a cosigner is <paramref name="authorityId" />; the instance holds a copy of the collection.</param>
	/// <param name="subtrees">The subtrees of <paramref name="landmarks" />, as <see cref="MerkleTreeLandmark.GetSubtrees" /> gives them, each once and proven against <paramref name="checkpoint" />; those of landmarks that have expired or that the validator has may be left out, and the instance holds a copy of the collection.</param>
	/// <exception cref="ArgumentNullException">An argument is <see langword="null" />.</exception>
	/// <exception cref="ArgumentOutOfRangeException"><paramref name="logNumber" /> is out of range.</exception>
	/// <exception cref="ArgumentException">A collection holds <see langword="null" />, <paramref name="landmarks" /> are none, not consecutive, not of increasing sizes or not of expirations in order, the tree of <paramref name="checkpoint" /> is smaller than that of the last landmark, <paramref name="signatures" /> has two of one cosigner or one of a later checkpoint whose tree is smaller than that of <paramref name="checkpoint" />, or <paramref name="subtrees" /> has one twice.</exception>
	public MerkleTreeLandmarkUpdate(TrustAnchorId authorityId, int logNumber, IEnumerable<MerkleTreeLandmark> landmarks, MerkleTreeCheckpoint checkpoint, IEnumerable<MerkleTreeCheckpointSignature> signatures, IEnumerable<MerkleTreeSubtree> subtrees)
	{
		ArgumentNullException.ThrowIfNull(authorityId);
		MerkleTreeAuthority.CheckLogNumber(logNumber);
		ArgumentNullException.ThrowIfNull(checkpoint);

		AuthorityId = authorityId;
		LogNumber = logNumber;
		Landmarks = Copy(landmarks);
		Checkpoint = checkpoint;
		Signatures = Copy(signatures);
		Subtrees = Copy(subtrees);

		if (Landmarks.Count is 0)
		{
			throw new ArgumentException("An update has at least one landmark, the one before those that it brings.", nameof(landmarks));
		}

		for (int i = 1; i < Landmarks.Count; ++i)
		{
			Landmarks[i].CheckFollows(Landmarks[i - 1], nameof(landmarks));
		}

		if (checkpoint.TreeSize < Landmarks[^1].TreeSize)
		{
			throw new ArgumentException("The tree of the checkpoint is smaller than that of the last landmark.", nameof(checkpoint));
		}

		foreach (MerkleTreeCheckpointSignature signature in Signatures)
		{
			if (!_signatures.TryAdd(signature.CosignerId, signature))
			{
				throw new ArgumentException($"Two signatures are of the cosigner {signature.CosignerId}.", nameof(signatures));
			}

			if (signature.LaterCheckpoint?.TreeSize < checkpoint.TreeSize)
			{
				throw new ArgumentException($"The checkpoint that the cosigner {signature.CosignerId} signed is not a later one, as its tree is smaller.", nameof(signatures));
			}
		}

		foreach (MerkleTreeSubtree subtree in Subtrees)
		{
			if (!_subtrees.TryAdd((subtree.Start, subtree.End), subtree))
			{
				throw new ArgumentException($"The subtree [{subtree.Start}, {subtree.End}) is there twice.", nameof(subtrees));
			}
		}
	}

	/// <summary>
	/// Gets the ID of the CA.
	/// </summary>
	public TrustAnchorId AuthorityId { get; }

	/// <summary>
	/// Gets the number of the log.
	/// </summary>
	public int LogNumber { get; }

	/// <summary>
	/// Gets the landmarks, of which the first is only the one before the others.
	/// </summary>
	public IReadOnlyList<MerkleTreeLandmark> Landmarks { get; }

	/// <summary>
	/// Gets the reference checkpoint.
	/// </summary>
	public MerkleTreeCheckpoint Checkpoint { get; }

	/// <summary>
	/// Gets the signatures that show that cosigners saw <see cref="Checkpoint" />.
	/// </summary>
	public IReadOnlyList<MerkleTreeCheckpointSignature> Signatures { get; }

	/// <summary>
	/// Gets the subtrees of the landmarks, with their proofs.
	/// </summary>
	public IReadOnlyList<MerkleTreeSubtree> Subtrees { get; }

	internal MerkleTreeCheckpointSignature? FindSignature(TrustAnchorId cosignerId)
	{
		return _signatures.GetValueOrDefault(cosignerId);
	}

	internal MerkleTreeSubtree? FindSubtree(ulong start, ulong end)
	{
		return _subtrees.GetValueOrDefault((start, end));
	}

	private static ImmutableArray<T> Copy<T>(IEnumerable<T> source, [CallerArgumentExpression(nameof(source))] string? parameterName = null) where T : class
	{
		ArgumentNullException.ThrowIfNull(source, parameterName);

		ImmutableArray<T> copy = [.. source];

		if (copy.Any(static item => item is null))
		{
			throw new ArgumentException("The collection includes null.", parameterName);
		}

		return copy;
	}
}
