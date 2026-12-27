using System.Collections.Immutable;
using System.Diagnostics.CodeAnalysis;
using System.Numerics;
using System.Runtime.InteropServices;

namespace CryptoBase.X509;

/// <summary>
/// Represents the result of validating the certificates that a peer presented: whether they are acceptable, every reason why not, and the certification path that the validator found.
/// </summary>
/// <remarks>
/// <para>
/// A result is valid exactly when <see cref="Errors" /> is empty.
/// The default value is invalid, with the single error <see cref="CertificateValidationError.Unspecified" /> and no path, so a result that is never set rejects the certificates.
/// </para>
/// <para>
/// A validator that wraps another can accept what the other rejects, or reject what it accepts, by passing the parts of its result that it keeps to <see cref="Create" />;
/// keeping <see cref="Path" />, <see cref="PathEnd" /> and <see cref="TrustAnchor" /> lets the caller still inspect the path, such as the signature algorithm of each certificate that the path relies on, which, for a trust anchor without a certificate, includes the last.
/// </para>
/// <para>
/// Instances are immutable, so they may be used concurrently, and their collections are never <see langword="null" />.
/// </para>
/// </remarks>
public readonly struct CertificateValidationResult : IEquatable<CertificateValidationResult>
{
	// The order of Errors that Error documents, most important first.
	private static readonly CertificateValidationError[] Priority =
	[
		CertificateValidationError.Malformed,
		CertificateValidationError.WeakAlgorithm,
		CertificateValidationError.UnsupportedAlgorithm,
		CertificateValidationError.InvalidSignature,
		CertificateValidationError.Expired,
		CertificateValidationError.Revoked,
		CertificateValidationError.InvalidOcspResponse,
		CertificateValidationError.UntrustedRoot,
		CertificateValidationError.NotValidForUsage,
		CertificateValidationError.RevocationUnknown,
		CertificateValidationError.Unspecified,
		CertificateValidationError.NameMismatch,
	];

	private static readonly IReadOnlyList<CertificateValidationError> DefaultErrors = ImmutableArray.Create(CertificateValidationError.Unspecified);

	// Null only in the default value.
	private readonly IReadOnlyList<CertificateValidationError>? _errors;

	private CertificateValidationResult(IReadOnlyList<CertificateValidationError> errors, IReadOnlyList<Certificate> path, CertificatePathEnd pathEnd, string? message, TrustAnchor? trustAnchor = null)
	{
		_errors = errors;
		Path = path;
		PathEnd = pathEnd;
		Message = message;
		TrustAnchor = trustAnchor;
	}

	/// <summary>
	/// Gets a result that accepts the certificates, with no path.
	/// </summary>
	public static CertificateValidationResult Valid => new([], [], CertificatePathEnd.None, null);

	/// <summary>
	/// Gets a value that indicates whether the certificates are acceptable, which is when <see cref="Errors" /> is empty.
	/// </summary>
	public bool IsValid => _errors is { Count: 0 };

	/// <summary>
	/// Gets the most important reason why the certificates are not acceptable, the first of <see cref="Errors" />, or <see cref="CertificateValidationError.Unspecified" /> if they are acceptable.
	/// </summary>
	/// <remarks>
	/// From the most important: <see cref="CertificateValidationError.Malformed" />, <see cref="CertificateValidationError.WeakAlgorithm" />, <see cref="CertificateValidationError.UnsupportedAlgorithm" />, <see cref="CertificateValidationError.InvalidSignature" />, <see cref="CertificateValidationError.Expired" />, <see cref="CertificateValidationError.Revoked" />, <see cref="CertificateValidationError.InvalidOcspResponse" />, <see cref="CertificateValidationError.UntrustedRoot" />, <see cref="CertificateValidationError.NotValidForUsage" />, <see cref="CertificateValidationError.RevocationUnknown" />, <see cref="CertificateValidationError.Unspecified" /> and <see cref="CertificateValidationError.NameMismatch" />: what makes the path unacceptable comes before whom the certificate identifies.
	/// A result from <see cref="Invalid" /> has the error given there.
	/// </remarks>
	public CertificateValidationError Error => _errors is [var first, ..] ? first : CertificateValidationError.Unspecified;

	/// <summary>
	/// Gets every reason why the certificates are not acceptable, each once and most important first, in the order that <see cref="Error" /> describes; empty exactly when they are acceptable.
	/// </summary>
	public IReadOnlyList<CertificateValidationError> Errors => _errors ?? DefaultErrors;

	/// <summary>
	/// Gets a description of the problems for diagnostics, or <see langword="null" />.
	/// </summary>
	public string? Message { get; }

	/// <summary>
	/// Gets the certification path that the validator found, the peer's certificate first and then each issuer, up to the certificate of a trust anchor, the certificate that a trust anchor without one issued, or the last certificate that the validator found;
	/// empty if the validator reports no path.
	/// </summary>
	/// <remarks>A result that accepts the certificates may have a path that <see cref="PathEnd" /> reports as not ending at a trust anchor, when the validator's policy allows such a path.</remarks>
	public IReadOnlyList<Certificate> Path => field ?? [];

	/// <summary>
	/// Gets where <see cref="Path" /> ends: <see cref="CertificatePathEnd.None" /> exactly when it is empty.
	/// </summary>
	public CertificatePathEnd PathEnd { get; }

	/// <summary>
	/// Gets the trust anchor that <see cref="Path" /> ends at, or <see langword="null" /> unless <see cref="PathEnd" /> is <see cref="CertificatePathEnd.TrustAnchor" />.
	/// </summary>
	/// <remarks>
	/// The last certificate of <see cref="Path" /> is the certificate of the anchor, if it has one, and otherwise the certificate that the anchor issued.
	/// The key of the issuer of that certificate is then <see cref="TrustAnchor.PublicKeyInfo" /> of this anchor, which <see cref="Path" /> does not hold.
	/// Only a valid result establishes that each certificate of the path issued the one before; the path of any other is the best that a validator found, whose signatures may not verify.
	/// </remarks>
	public TrustAnchor? TrustAnchor { get; }

	/// <summary>
	/// Creates a result that rejects the certificates for one reason, with no path.
	/// </summary>
	/// <param name="error">Why the certificates are not acceptable.</param>
	/// <param name="message">A description of the problem for diagnostics, or <see langword="null" />.</param>
	/// <returns>The result, whose <see cref="Errors" /> holds <paramref name="error" /> alone.</returns>
	public static CertificateValidationResult Invalid(CertificateValidationError error, string? message = null)
	{
		return new CertificateValidationResult(ImmutableArray.Create(error), [], CertificatePathEnd.None, message);
	}

	/// <summary>
	/// Creates a result from its errors and its path: one that accepts the certificates if <paramref name="errors" /> is empty, and rejects them otherwise.
	/// </summary>
	/// <remarks>The result holds each error once, ordered as <see cref="Error" /> describes, and holds a copy of the path.</remarks>
	/// <param name="errors">Why the certificates are not acceptable, in any order and with any repeats; empty if they are acceptable.</param>
	/// <param name="path">The certification path, the peer's certificate first; empty for none.</param>
	/// <param name="pathEnd">Where <paramref name="path" /> ends; <see cref="CertificatePathEnd.None" /> exactly when it is empty.</param>
	/// <param name="message">A description of the problems for diagnostics, or <see langword="null" />.</param>
	/// <param name="trustAnchor">
	/// The trust anchor that <paramref name="path" /> ends at, for a <paramref name="pathEnd" /> of <see cref="CertificatePathEnd.TrustAnchor" />.
	/// It is one whose certificate is the last of <paramref name="path" />, one without a certificate, which issued the last, or <see langword="null" /> for an anchor that is the last certificate of <paramref name="path" />.
	/// </param>
	/// <returns>The result.</returns>
	/// <exception cref="ArgumentNullException"><paramref name="errors" /> or <paramref name="path" /> is <see langword="null" />.</exception>
	/// <exception cref="ArgumentOutOfRangeException"><paramref name="errors" /> holds a value that is not defined, or <paramref name="pathEnd" /> is not defined.</exception>
	/// <exception cref="ArgumentException">
	/// <paramref name="path" /> holds <see langword="null" />, or is empty when <paramref name="pathEnd" /> is not <see cref="CertificatePathEnd.None" /> or is not empty when it is.
	/// -or-
	/// <paramref name="trustAnchor" /> is given for another <paramref name="pathEnd" />, or has a certificate that is not the last of <paramref name="path" />.
	/// </exception>
	public static CertificateValidationResult Create(IEnumerable<CertificateValidationError> errors, IEnumerable<Certificate> path, CertificatePathEnd pathEnd, string? message = null, TrustAnchor? trustAnchor = null)
	{
		ArgumentNullException.ThrowIfNull(errors);
		ArgumentNullException.ThrowIfNull(path);
		return CreateOwned(errors, [.. path], pathEnd, message, trustAnchor);
	}

	// As Create, for a path that the result may keep, as no one else holds it.
	internal static CertificateValidationResult CreateOwned(IEnumerable<CertificateValidationError> errors, Certificate[] path, CertificatePathEnd pathEnd, string? message = null, TrustAnchor? trustAnchor = null)
	{
		// A bit for each rank in Priority, which has fewer than 32 values.
		int present = 0;

		foreach (CertificateValidationError error in errors)
		{
			int rank = Array.IndexOf(Priority, error);

			if (rank < 0)
			{
				throw new ArgumentOutOfRangeException(nameof(errors), error, "The errors include a value that is not defined.");
			}

			present |= 1 << rank;
		}

		IReadOnlyList<CertificateValidationError> ordered = [];

		if (present is not 0)
		{
			CertificateValidationError[] distinct = new CertificateValidationError[BitOperations.PopCount((uint)present)];
			int count = 0;

			for (int i = 0; i < Priority.Length; ++i)
			{
				if ((present >> i & 1) is not 0)
				{
					distinct[count++] = Priority[i];
				}
			}

			ordered = ImmutableCollectionsMarshal.AsImmutableArray(distinct);
		}

		if (Array.IndexOf(path, null) >= 0)
		{
			throw new ArgumentException("The path holds null.", nameof(path));
		}

		if (pathEnd is not (CertificatePathEnd.None or CertificatePathEnd.TrustAnchor or CertificatePathEnd.UntrustedRoot or CertificatePathEnd.MissingIssuer))
		{
			throw new ArgumentOutOfRangeException(nameof(pathEnd), pathEnd, "The path end is not defined.");
		}

		bool empty = path.Length is 0;

		if (empty != pathEnd is CertificatePathEnd.None)
		{
			throw new ArgumentException("The path must be empty exactly when its end is None.", nameof(pathEnd));
		}

		if (pathEnd is CertificatePathEnd.TrustAnchor)
		{
			trustAnchor ??= new TrustAnchor(path[^1]);

			if (trustAnchor.Certificate is { } certificate && !certificate.Encoded.Span.SequenceEqual(path[^1].Encoded.Span))
			{
				throw new ArgumentException("The certificate of the trust anchor is not the last of the path.", nameof(trustAnchor));
			}
		}
		else if (trustAnchor is not null)
		{
			throw new ArgumentException("Only a path that ends at a trust anchor has one.", nameof(trustAnchor));
		}

		return new CertificateValidationResult(ordered, empty ? [] : ImmutableCollectionsMarshal.AsImmutableArray(path), pathEnd, message, trustAnchor);
	}

	/// <summary>
	/// Determines whether another result has the same errors, path, path end, trust anchor and message.
	/// </summary>
	/// <remarks>The paths must hold the same <see cref="Certificate" /> instances, and the trust anchors be the same instance or have the same one as their certificate.</remarks>
	/// <param name="other">The result to compare with.</param>
	/// <returns><see langword="true" /> if <paramref name="other" /> is equal; otherwise, <see langword="false" />.</returns>
	public bool Equals(CertificateValidationResult other)
	{
		// Create makes a new anchor of the last certificate for each result, so anchors of the same certificate are equal.
		return PathEnd == other.PathEnd && Message == other.Message && Errors.SequenceEqual(other.Errors) && Path.SequenceEqual(other.Path)
			&& (ReferenceEquals(TrustAnchor, other.TrustAnchor) || TrustAnchor?.Certificate is { } certificate && ReferenceEquals(certificate, other.TrustAnchor?.Certificate));
	}

	/// <summary>
	/// Determines whether an object is a result with the same errors, path, path end, trust anchor and message.
	/// </summary>
	/// <remarks>The paths must hold the same <see cref="Certificate" /> instances, and the trust anchors be the same instance or have the same one as their certificate.</remarks>
	/// <param name="obj">The object to compare with.</param>
	/// <returns><see langword="true" /> if <paramref name="obj" /> is an equal result; otherwise, <see langword="false" />.</returns>
	public override bool Equals([NotNullWhen(true)] object? obj)
	{
		return obj is CertificateValidationResult other && Equals(other);
	}

	/// <inheritdoc />
	public override int GetHashCode()
	{
		return HashCode.Combine(Error, Errors.Count, Path.Count, PathEnd, Message);
	}

	/// <summary>
	/// Determines whether two results have the same errors, path, path end, trust anchor and message.
	/// </summary>
	/// <remarks>The paths must hold the same <see cref="Certificate" /> instances, and the trust anchors be the same instance or have the same one as their certificate.</remarks>
	/// <param name="left">The first result.</param>
	/// <param name="right">The second result.</param>
	/// <returns><see langword="true" /> if the results are equal; otherwise, <see langword="false" />.</returns>
	public static bool operator ==(CertificateValidationResult left, CertificateValidationResult right)
	{
		return left.Equals(right);
	}

	/// <summary>
	/// Determines whether two results differ in their errors, path, path end, trust anchor or message.
	/// </summary>
	/// <remarks>The paths must hold the same <see cref="Certificate" /> instances to be equal, and the trust anchors be the same instance or have the same one as their certificate.</remarks>
	/// <param name="left">The first result.</param>
	/// <param name="right">The second result.</param>
	/// <returns><see langword="true" /> if the results differ; otherwise, <see langword="false" />.</returns>
	public static bool operator !=(CertificateValidationResult left, CertificateValidationResult right)
	{
		return !left.Equals(right);
	}
}
