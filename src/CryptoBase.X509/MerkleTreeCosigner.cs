using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;

namespace CryptoBase.X509;

/// <summary>
/// Represents a cosigner of the issuance logs of Merkle Tree CAs (draft-ietf-plants-merkle-tree-certs-09, Sec. 5.3) other than the CA itself, such as a mirror that serves a copy of a log, whose signatures <see cref="MerkleTreeCosignerPolicy" /> requires.
/// </summary>
/// <remarks>
/// A cosigner is not a trust anchor: its key signs what it saw of a log and never a certificate, and the ID of a cosigner names one key and one signature algorithm for good, as a cosigner that changes either takes a new ID (Sec. 5.3.3).
/// Instances are immutable, so one serves the policies of any number of CAs.
/// </remarks>
public sealed class MerkleTreeCosigner
{
	/// <summary>
	/// Initializes a cosigner.
	/// </summary>
	/// <param name="id">The ID of the cosigner.</param>
	/// <param name="publicKeyInfo">The key with which the cosigner signs.</param>
	/// <param name="signatureAlgorithm">The algorithm with which the cosigner signs, one that <see cref="AlgorithmIdentifier.FromSignatureAlgorithm" /> takes.</param>
	/// <param name="operatorName">The name of the organization that runs the cosigner, which the caller chooses: cosigners of one name, whatever the case of its letters, count as one. It neither starts nor ends with white space.</param>
	/// <exception cref="ArgumentNullException"><paramref name="id" />, <paramref name="publicKeyInfo" /> or <paramref name="operatorName" /> is <see langword="null" />.</exception>
	/// <exception cref="ArgumentException"><paramref name="operatorName" /> is empty, or starts or ends with white space.</exception>
	/// <exception cref="NotSupportedException"><paramref name="signatureAlgorithm" /> is not a signature algorithm of X.509 that the package supports.</exception>
	public MerkleTreeCosigner(TrustAnchorId id, SubjectPublicKeyInfo publicKeyInfo, SignatureAlgorithm signatureAlgorithm, string operatorName)
	{
		ArgumentNullException.ThrowIfNull(id);
		ArgumentNullException.ThrowIfNull(publicKeyInfo);
		CheckOperatorName(operatorName);

		// Throws for an algorithm that X.509 does not name.
		AlgorithmIdentifier.FromSignatureAlgorithm(signatureAlgorithm);

		Id = id;
		PublicKeyInfo = publicKeyInfo;
		SignatureAlgorithm = signatureAlgorithm;
		OperatorName = operatorName;
	}

	/// <summary>
	/// Gets the ID of the cosigner.
	/// </summary>
	public TrustAnchorId Id { get; }

	/// <summary>
	/// Gets the key with which the cosigner signs.
	/// </summary>
	public SubjectPublicKeyInfo PublicKeyInfo { get; }

	/// <summary>
	/// Gets the algorithm with which the cosigner signs.
	/// </summary>
	public SignatureAlgorithm SignatureAlgorithm { get; }

	/// <summary>
	/// Gets the name of the organization that runs the cosigner.
	/// </summary>
	public string OperatorName { get; }

	// Names that read as one are those of one operator, which would otherwise count twice.
	internal static StringComparer OperatorNameComparer => StringComparer.OrdinalIgnoreCase;

	internal static void CheckOperatorName([NotNull] string? operatorName, [CallerArgumentExpression(nameof(operatorName))] string? parameterName = null)
	{
		ArgumentException.ThrowIfNullOrEmpty(operatorName, parameterName);

		if (char.IsWhiteSpace(operatorName[0]) || char.IsWhiteSpace(operatorName[^1]))
		{
			throw new ArgumentException("The name of the operator starts or ends with white space.", parameterName);
		}
	}
}
