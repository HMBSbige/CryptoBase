using System.Collections.Immutable;
using System.Numerics;

namespace CryptoBase.X509;

/// <summary>
/// Represents a Merkle Tree CA (draft-ietf-plants-merkle-tree-certs-09, Sec. 5) that the caller trusts: its ID, the key and the algorithm with which it signs subtrees of its issuance logs, the other cosigners that must have signed them, and the serial numbers that are revoked.
/// </summary>
/// <remarks>
/// <para>
/// A Merkle Tree CA signs no certificate.
/// It adds what it certifies to a log, whose entries are the leaves of a Merkle Tree, and signs subtrees of that tree;
/// a certificate has a proof that its entry is in a subtree in place of a signature.
/// So the key of a Merkle Tree CA is no key of an ordinary CA, and such a CA is trusted only as a <see cref="TrustAnchor" /> made from this type.
/// <see cref="TrustAnchorCertificateValidator" /> accepts nothing by an anchor made from the certificate of one, but a name and a key alone do not show that they are those of one.
/// </para>
/// <para>
/// The hash function of the logs is SHA-256, the only one for which the draft defines an extension.
/// An authority does not change once it is made, so one instance serves any number of validators and threads; what a validator learns of the logs it keeps itself.
/// The draft is not an RFC yet, and a later version of it may change what the type takes and verifies.
/// </para>
/// </remarks>
public sealed class MerkleTreeAuthority
{
	// The serial number of a certificate is (log_number << 48) | index (Sec. 6.2); a log has at most 2^48-1 entries, and its number is 1 to 2^16-1 (Sec. 5.2).
	internal const int IndexBits = 48;
	internal const ulong MaxTreeSize = (1UL << IndexBits) - 1;
	internal const int MaxLogNumber = ushort.MaxValue;

	// What follows the ID of the CA in the IDs of its logs, landmarks and landmark groups (Sec. 5.1).
	private const ulong Logs = 0;
	private const ulong Landmarks = 1;
	private const ulong LandmarkGroups = 2;

	private static readonly Comparer<MerkleTreeSerialNumberRange> ByFirst = Comparer<MerkleTreeSerialNumberRange>.Create(static (left, right) => left.First.CompareTo(right.First));

	// The extension of the certificate, or for an authority without one that of the certificate that would represent it.
	private readonly MerkleTreeAuthorityExtension _extension;

	// RevokedSerialNumbers and what the extension does not allow, as ranges in order with other serial numbers between any two of them.
	// The first one starts at 0, as there is no log 0.
	private readonly ImmutableArray<MerkleTreeSerialNumberRange> _revokedRanges;

	/// <summary>
	/// Initializes a Merkle Tree CA from the certificate that represents it (Sec. 5.5 of the draft).
	/// </summary>
	/// <remarks>
	/// The subject of the certificate is the ID of the CA, its key usage allows keyCertSign, and its basic constraints assert cA.
	/// Its critical extension <see cref="CertificateExtension.MerkleTreeAuthority" /> gives the signature algorithm and the lower and upper bounds on serial numbers.
	/// Numbers outside these bounds are revoked.
	/// If the lower bound exceeds the upper bound, all serial numbers are revoked.
	/// Its issuer and its signature are not looked at, and it may have no signature (RFC 9925).
	/// A validator holds the CA to the validity period and the extensions of the certificate, as it does any other trust anchor that is a certificate.
	/// </remarks>
	/// <param name="certificate">The certificate of the CA.</param>
	/// <param name="cosignerPolicy">Which cosigners must have signed what the CA issues; <see cref="MerkleTreeCosignerPolicy.AuthorityOnly" /> requires no transparency.</param>
	/// <param name="operatorName">The name of the organization that runs the CA, as <see cref="MerkleTreeCosigner.OperatorName" /> has it for the cosigners of that organization, which do not count for the CA; only for a policy that requires no cosigner may it be <see langword="null" />.</param>
	/// <exception cref="ArgumentNullException"><paramref name="certificate" /> or <paramref name="cosignerPolicy" /> is <see langword="null" />, or <paramref name="operatorName" /> is although <paramref name="cosignerPolicy" /> requires cosigners.</exception>
	/// <exception cref="ArgumentException"><paramref name="certificate" /> does not represent a Merkle Tree CA as the draft requires, or its ID has more than 30 bytes, which leave no room for the IDs of its logs, or <paramref name="operatorName" /> is empty or starts or ends with white space, or <paramref name="cosignerPolicy" /> requires cosigners of more operators than it has beside that of the CA, or has a cosigner whose ID is that of the CA or lies under it, or one of another operator that has the key of the CA.</exception>
	/// <exception cref="NotSupportedException">The signature algorithm of the CA is not one that <see cref="AlgorithmIdentifier.TryGetSignatureAlgorithm" /> names.</exception>
	public MerkleTreeAuthority(Certificate certificate, MerkleTreeCosignerPolicy cosignerPolicy, string? operatorName = null)
	{
		ArgumentNullException.ThrowIfNull(certificate);
		ArgumentNullException.ThrowIfNull(cosignerPolicy);

		if (certificate.Version is not 3)
		{
			throw new ArgumentException("The certificate is not of version 3.", nameof(certificate));
		}

		if (!TrustAnchorId.TryDecodeName(certificate.Subject.Span, out TrustAnchorId? id))
		{
			throw new ArgumentException("The subject of the certificate is not a trust anchor ID.", nameof(certificate));
		}

		DecodedExtensions extensions = certificate.DecodedExtensions;

		if (!extensions.HasMerkleTreeAuthority)
		{
			throw new ArgumentException("The certificate has no Merkle Tree CA extension.", nameof(certificate));
		}

		if (!certificate.Extensions.Any(static extension => extension is { Oid: CertificateExtension.MerkleTreeAuthority, Critical: true }))
		{
			throw new ArgumentException("The Merkle Tree CA extension of the certificate is not critical.", nameof(certificate));
		}

		if (extensions.MerkleTreeAuthority.Value is not { } extension)
		{
			throw new ArgumentException("The Merkle Tree CA extension of the certificate is invalid.", nameof(certificate), extensions.MerkleTreeAuthority.Error);
		}

		if (certificate.KeyUsage?.HasFlag(X509KeyUsageFlags.KeyCertSign) is not true)
		{
			throw new ArgumentException("The certificate has no key usage that allows keyCertSign.", nameof(certificate));
		}

		if (extensions.BasicConstraints.Value is not { CertificateAuthority: true })
		{
			throw new ArgumentException("The certificate has no basic constraints that assert cA.", nameof(certificate), extensions.BasicConstraints.Error);
		}

		if (!extension.SignatureAlgorithm.TryGetSignatureAlgorithm(out SignatureAlgorithm signatureAlgorithm))
		{
			throw new NotSupportedException($"The signature algorithm {extension.SignatureAlgorithm.Oid} of the Merkle Tree CA is not supported.");
		}

		Cosigners = GetCosigners(id, certificate.PublicKeyInfo, cosignerPolicy, operatorName, nameof(certificate));

		Id = id;
		Certificate = certificate;
		Subject = certificate.Subject;
		PublicKeyInfo = certificate.PublicKeyInfo;
		SignatureAlgorithm = signatureAlgorithm;
		CosignerPolicy = cosignerPolicy;
		OperatorName = operatorName;
		_extension = extension;
		RevokedSerialNumbers = [];
	}

	/// <summary>
	/// Initializes a Merkle Tree CA from its ID, key and signature algorithm.
	/// </summary>
	/// <remarks>
	/// Without a certificate, no validity period and no extension limits the CA, as for a <see cref="TrustAnchor" /> that is a name and a key alone, and only <see cref="RevokedSerialNumbers" /> limits its serial numbers.
	/// </remarks>
	/// <param name="id">The ID of the CA, which is also that of the CA as a cosigner.</param>
	/// <param name="publicKeyInfo">The key with which the CA signs subtrees.</param>
	/// <param name="signatureAlgorithm">The algorithm with which the CA signs subtrees, one that <see cref="AlgorithmIdentifier.FromSignatureAlgorithm" /> takes.</param>
	/// <param name="cosignerPolicy">Which cosigners must have signed what the CA issues; <see cref="MerkleTreeCosignerPolicy.AuthorityOnly" /> requires no transparency.</param>
	/// <param name="operatorName">The name of the organization that runs the CA, as <see cref="MerkleTreeCosigner.OperatorName" /> has it for the cosigners of that organization, which do not count for the CA; only for a policy that requires no cosigner may it be <see langword="null" />.</param>
	/// <exception cref="ArgumentNullException"><paramref name="id" />, <paramref name="publicKeyInfo" /> or <paramref name="cosignerPolicy" /> is <see langword="null" />, or <paramref name="operatorName" /> is although <paramref name="cosignerPolicy" /> requires cosigners.</exception>
	/// <exception cref="ArgumentException"><paramref name="id" /> has more than 30 bytes, which leave no room for the IDs of the logs of the CA, or <paramref name="operatorName" /> is empty or starts or ends with white space, or <paramref name="cosignerPolicy" /> requires cosigners of more operators than it has beside that of the CA, or has a cosigner whose ID is that of the CA or lies under it, or one of another operator that has the key of the CA.</exception>
	/// <exception cref="NotSupportedException"><paramref name="signatureAlgorithm" /> is not a signature algorithm of X.509 that the package supports.</exception>
	public MerkleTreeAuthority(TrustAnchorId id, SubjectPublicKeyInfo publicKeyInfo, SignatureAlgorithm signatureAlgorithm, MerkleTreeCosignerPolicy cosignerPolicy, string? operatorName = null)
	{
		ArgumentNullException.ThrowIfNull(id);
		ArgumentNullException.ThrowIfNull(publicKeyInfo);
		ArgumentNullException.ThrowIfNull(cosignerPolicy);

		Cosigners = GetCosigners(id, publicKeyInfo, cosignerPolicy, operatorName, nameof(id));

		Id = id;
		Subject = id.EncodeName();
		PublicKeyInfo = publicKeyInfo;
		SignatureAlgorithm = signatureAlgorithm;
		CosignerPolicy = cosignerPolicy;
		OperatorName = operatorName;
		_extension = new MerkleTreeAuthorityExtension(AlgorithmIdentifier.FromSignatureAlgorithm(signatureAlgorithm), MaxTreeSize + 1, ulong.MaxValue);
		RevokedSerialNumbers = [];
	}

	/// <summary>
	/// Gets the ID of the CA.
	/// </summary>
	public TrustAnchorId Id { get; }

	/// <summary>
	/// Gets the certificate that represents the CA, or <see langword="null" /> for one made from its ID and key alone.
	/// </summary>
	public Certificate? Certificate { get; }

	internal ReadOnlyMemory<byte> Subject { get; }

	/// <summary>
	/// Gets the key with which the CA signs subtrees of its logs.
	/// </summary>
	public SubjectPublicKeyInfo PublicKeyInfo { get; }

	/// <summary>
	/// Gets the algorithm with which the CA signs subtrees of its logs.
	/// </summary>
	public SignatureAlgorithm SignatureAlgorithm { get; }

	/// <summary>
	/// Gets which cosigners must have signed what the CA issues.
	/// </summary>
	public MerkleTreeCosignerPolicy CosignerPolicy { get; }

	/// <summary>
	/// Gets the name of the organization that runs the CA, whose cosigners do not count for it, or <see langword="null" /> if the caller gave none.
	/// </summary>
	public string? OperatorName { get; }

	// The cosigners that count, those of CosignerPolicy that other operators than that of the CA run.
	internal ImmutableArray<MerkleTreeCosigner> Cosigners { get; }

	/// <summary>
	/// Gets the ranges of serial numbers that are revoked (Sec. 7.5 of the draft), beyond those that <see cref="Certificate" /> does not allow; empty by default.
	/// </summary>
	/// <remarks>
	/// A range may revoke the entries of a log before the first one that monitors can still see, those after a time from which the CA is no longer trusted, or the numbers of logs that the CA should not use.
	/// A certificate whose serial number is in a range is refused with <see cref="CertificateValidationError.Revoked" />, whatever the revocation mode of the validator and even if its subtree is trusted.
	/// The authority holds a copy of the collection, whose ranges may overlap.
	/// </remarks>
	/// <exception cref="ArgumentNullException">The value set is <see langword="null" />.</exception>
	public IReadOnlyCollection<MerkleTreeSerialNumberRange> RevokedSerialNumbers
	{
		get;
		init
		{
			ArgumentNullException.ThrowIfNull(value);

			ImmutableArray<MerkleTreeSerialNumberRange> ranges = [.. value];
			field = ranges;
			_revokedRanges = Merge(ranges, _extension);
		}
	}

	/// <summary>
	/// Gets the ID of an issuance log of the CA (Sec. 5.2 of the draft), which cosigners sign with a subtree of the log.
	/// </summary>
	/// <param name="logNumber">The number of the log, 1 to 65535.</param>
	/// <returns>The ID, that of the CA followed by 0 and the number of the log.</returns>
	/// <exception cref="ArgumentOutOfRangeException"><paramref name="logNumber" /> is out of range.</exception>
	/// <exception cref="ArgumentException">The ID would be longer than 32 bytes.</exception>
	public TrustAnchorId GetLogId(int logNumber)
	{
		CheckLogNumber(logNumber);
		return FindLogId(logNumber) ?? throw TooLong();
	}

	/// <summary>
	/// Gets the ID of the trust anchor that a landmark is (Sec. 8.2 of the draft), which is that of the landmark-relative certificates that are proven in its subtrees.
	/// </summary>
	/// <param name="logNumber">The number of the log, 1 to 65535.</param>
	/// <param name="landmarkNumber">The number of the landmark, at least 1.</param>
	/// <returns>The ID, that of the CA followed by 1, the number of the log and the number of the landmark.</returns>
	/// <exception cref="ArgumentOutOfRangeException"><paramref name="logNumber" /> or <paramref name="landmarkNumber" /> is out of range.</exception>
	/// <exception cref="ArgumentException">The ID would be longer than 32 bytes.</exception>
	public TrustAnchorId GetLandmarkId(int logNumber, ulong landmarkNumber)
	{
		CheckLogNumber(logNumber);
		ArgumentOutOfRangeException.ThrowIfZero(landmarkNumber);
		return Id.Append(Landmarks, (ulong)logNumber, landmarkNumber) ?? throw TooLong();
	}

	/// <summary>
	/// Gets the ID of the trust anchor group of the CA itself and of the landmarks of a log up to one (Sec. 8.2.1 of the draft).
	/// </summary>
	/// <param name="logNumber">The number of the log, 1 to 65535.</param>
	/// <param name="landmarkNumber">The number of the latest landmark of the group, at least 1.</param>
	/// <returns>The ID, that of the CA followed by 2, the number of the log and the number of the landmark.</returns>
	/// <exception cref="ArgumentOutOfRangeException"><paramref name="logNumber" /> or <paramref name="landmarkNumber" /> is out of range.</exception>
	/// <exception cref="ArgumentException">The ID would be longer than 32 bytes.</exception>
	public TrustAnchorId GetLandmarkGroupId(int logNumber, ulong landmarkNumber)
	{
		CheckLogNumber(logNumber);
		ArgumentOutOfRangeException.ThrowIfZero(landmarkNumber);
		return FindLandmarkGroupId(logNumber, landmarkNumber) ?? throw TooLong();
	}

	// GetLogId and GetLandmarkGroupId for numbers that are in range, or null if the ID would be too long.
	internal TrustAnchorId? FindLogId(int logNumber)
	{
		return Id.Append(Logs, (ulong)logNumber);
	}

	internal TrustAnchorId? FindLandmarkGroupId(int logNumber, ulong landmarkNumber)
	{
		return Id.Append(LandmarkGroups, (ulong)logNumber, landmarkNumber);
	}

	internal static void CheckLogNumber(int logNumber)
	{
		ArgumentOutOfRangeException.ThrowIfLessThan(logNumber, 1);
		ArgumentOutOfRangeException.ThrowIfGreaterThan(logNumber, MaxLogNumber);
	}

	// The value of the contents of an INTEGER, if it is a serial number of a log: 2^48 to 2^64-1, as there is no log 0.
	internal static bool TryReadSerialNumber(ReadOnlySpan<byte> contents, out ulong serialNumber)
	{
		return TryRead(contents, out serialNumber) && serialNumber > MaxTreeSize;

		// UInt64 implements the method explicitly, so only a type parameter gives access to it.
		static bool TryRead<T>(ReadOnlySpan<byte> source, out T value) where T : IBinaryInteger<T>
		{
			return T.TryReadBigEndian(source, isUnsigned: false, out value);
		}
	}

	// Whether the serial number is one that the certificate of the CA does not allow, or one of RevokedSerialNumbers.
	internal bool IsRevoked(ulong serialNumber)
	{
		return IsRevoked(new MerkleTreeSerialNumberRange(serialNumber, serialNumber));
	}

	// Whether the serial number of every entry that the log can have is revoked.
	// The last of them has the index 2^48-2, as a log has at most 2^48-1 entries (Sec. 5.2).
	internal bool IsLogRevoked(int logNumber)
	{
		return IsRevoked(MerkleTreeSerialNumberRange.FromLog(logNumber, lastIndex: MaxTreeSize - 1));
	}

	// Whether an entry of a log that has an ID may have a serial number that is not revoked.
	// The least of them decides, as the ID of a log is no longer than those of the logs after it; no entry has the last serial number of a log (Sec. 5.2).
	internal bool HasSerialNumberLeft()
	{
		foreach (MerkleTreeSerialNumberRange revoked in _revokedRanges)
		{
			// After the greatest serial number comes 0, which is always revoked.
			ulong next = revoked.Last + 1;

			if ((next & MaxTreeSize) is MaxTreeSize)
			{
				++next;
			}

			if (!IsRevoked(next))
			{
				return FindLogId((int)(next >> IndexBits)) is not null;
			}
		}

		return false;
	}

	// The certificate, or for an authority without one the certificate that would represent it (Sec. 5.5), which nothing signed and whose key may sign CRLs too.
	// A validator reads the name, the key and the kind of an issuer from a certificate, so the authority is carried as one, which is neither reported nor matched with a certificate that a peer presents.
	internal Certificate GetCarrier()
	{
		if (Certificate is { } certificate)
		{
			return certificate;
		}

		// BasicConstraints { cA TRUE }, and KeyUsage { keyCertSign, cRLSign }.
		CertificateExtension[] extensions =
		[
			new(CertificateExtension.BasicConstraints, true, [0x30, 0x03, 0x01, 0x01, 0xFF]),
			new(CertificateExtension.KeyUsage, true, [0x03, 0x02, 0x01, 0x06]),
			_extension.Encode()
		];

		return UnsignedCertificate.Create(Subject.Span, PublicKeyInfo, extensions);
	}

	// The cosigners of the policy that count for the CA, after the checks of both constructors: that the ID leaves room for those of the logs, that these cosigners are of enough operators, and that no cosigner is the CA itself.
	private static ImmutableArray<MerkleTreeCosigner> GetCosigners(TrustAnchorId id, SubjectPublicKeyInfo publicKeyInfo, MerkleTreeCosignerPolicy cosignerPolicy, string? operatorName, string idParameterName)
	{
		if (id.Append(Logs, 1) is null)
		{
			throw new ArgumentException($"The ID {id} is too long for a Merkle Tree CA, whose logs have IDs under it.", idParameterName);
		}

		if (operatorName is not null || cosignerPolicy.RequiredOperators > 0)
		{
			MerkleTreeCosigner.CheckOperatorName(operatorName);
		}

		StringComparer comparer = MerkleTreeCosigner.OperatorNameComparer;
		ImmutableArray<MerkleTreeCosigner> cosigners = [.. cosignerPolicy.Cosigners.Where(cosigner => !comparer.Equals(cosigner.OperatorName, operatorName))];
		int operators = cosigners.DistinctBy(static cosigner => cosigner.OperatorName, comparer).Count();

		if (operators < cosignerPolicy.RequiredOperators)
		{
			throw new ArgumentException($"The policy requires cosigners of {cosignerPolicy.RequiredOperators} operators other than that of the CA, {operatorName}, and has those of only {operators}.", nameof(cosignerPolicy));
		}

		if (cosignerPolicy.Cosigners.FirstOrDefault(cosigner => cosigner.Id.IsWithin(id)) is { } reserved)
		{
			throw new ArgumentException($"The ID of the cosigner {reserved.Id} is that of the CA or lies under it.", nameof(cosignerPolicy));
		}

		// The operator of the CA may use its key as another cosigner too (Sec. 5.3), which does not count.
		if (cosigners.FirstOrDefault(cosigner => cosigner.PublicKeyInfo.PublicKey.Span.SequenceEqual(publicKeyInfo.PublicKey.Span)) is { } same)
		{
			throw new ArgumentException($"The cosigner {same.Id} has the key of the CA, but another operator.", nameof(cosignerPolicy));
		}

		return cosigners;
	}

	private static ArgumentException TooLong()
	{
		return new ArgumentException($"The ID would be longer than {TrustAnchorId.MaxLength} bytes.");
	}

	// The union of the ranges and of what the extension does not allow, as _revokedRanges has it.
	private static ImmutableArray<MerkleTreeSerialNumberRange> Merge(ImmutableArray<MerkleTreeSerialNumberRange> revoked, MerkleTreeAuthorityExtension extension)
	{
		List<MerkleTreeSerialNumberRange> ranges = [new(0, extension.MinSerial - 1), .. revoked];

		if (extension.MaxSerial < ulong.MaxValue)
		{
			ranges.Add(new MerkleTreeSerialNumberRange(extension.MaxSerial + 1, ulong.MaxValue));
		}

		ranges.Sort(ByFirst);
		List<MerkleTreeSerialNumberRange> merged = [];

		foreach (MerkleTreeSerialNumberRange range in ranges)
		{
			if (merged is [.., MerkleTreeSerialNumberRange previous] && (previous.Last is ulong.MaxValue || range.First <= previous.Last + 1))
			{
				merged[^1] = new MerkleTreeSerialNumberRange(previous.First, Math.Max(previous.Last, range.Last));
			}
			else
			{
				merged.Add(range);
			}
		}

		return [.. merged];
	}

	// Whether all of the serial numbers are revoked: whether one range has them, the last one that starts no later than they do.
	private bool IsRevoked(MerkleTreeSerialNumberRange serialNumbers)
	{
		int index = _revokedRanges.BinarySearch(serialNumbers, ByFirst);
		return serialNumbers.Last <= _revokedRanges[index < 0 ? ~index - 1 : index].Last;
	}
}
