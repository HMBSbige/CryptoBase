using System.Runtime.InteropServices;

namespace CryptoBase.X509;

/// <summary>
/// Describes the certificates that a peer presented and what they are for.
/// </summary>
public sealed class CertificateValidationContext
{
	/// <summary>
	/// Initializes a context.
	/// </summary>
	/// <param name="presentedCertificates">The certificates as the peer presented them, its own first; the context holds a copy of the list.</param>
	/// <param name="usage">What the certificate authenticates.</param>
	/// <exception cref="ArgumentNullException"><paramref name="presentedCertificates" /> is <see langword="null" />.</exception>
	/// <exception cref="ArgumentException"><paramref name="presentedCertificates" /> is empty or holds <see langword="null" />.</exception>
	/// <exception cref="ArgumentOutOfRangeException"><paramref name="usage" /> is not defined.</exception>
	public CertificateValidationContext(IReadOnlyList<Certificate> presentedCertificates, CertificateUsage usage)
	{
		ArgumentNullException.ThrowIfNull(presentedCertificates);

		Certificate[] copy = [.. presentedCertificates];

		if (copy.Length is 0 || Array.IndexOf(copy, null) >= 0)
		{
			throw new ArgumentException("The presented certificates must include at least one certificate and no null.", nameof(presentedCertificates));
		}

		if (!Enum.IsDefined(usage))
		{
			throw new ArgumentOutOfRangeException(nameof(usage), usage, "The usage is not defined.");
		}

		PresentedCertificates = ImmutableCollectionsMarshal.AsImmutableArray(copy);
		Usage = usage;
	}

	/// <summary>
	/// Gets the certificates as the peer presented them, its own first.
	/// </summary>
	/// <remarks>The others may be in any order and include certificates that the path does not need.</remarks>
	public IReadOnlyList<Certificate> PresentedCertificates { get; }

	/// <summary>
	/// Gets what the certificate authenticates.
	/// </summary>
	public CertificateUsage Usage { get; }

	/// <summary>
	/// Gets the DNS name or IP address that the certificate must identify, or <see langword="null" /> for the validator to check no identity.
	/// </summary>
	/// <remarks>
	/// <see langword="null" /> does not authenticate the peer: a result that accepts the certificates then says nothing about whom the peer's certificate identifies, so the caller must bind the identity another way, such as a server that authorizes the client's certificate itself or an expected digest from a trusted source.
	/// S/MIME takes no host name, so <see cref="CertificateUsage.EmailProtection" /> requires <see langword="null" />.
	/// </remarks>
	/// <exception cref="ArgumentException">The value set is not <see langword="null" />, and <see cref="Usage" /> is <see cref="CertificateUsage.EmailProtection" />.</exception>
	public string? HostName
	{
		get;
		init
		{
			if (value is not null && Usage is CertificateUsage.EmailProtection)
			{
				throw new ArgumentException("S/MIME takes no host name.", nameof(value));
			}

			field = value;
		}
	}

	/// <summary>
	/// Gets the mail address that the peer's certificate must name, or <see langword="null" /> for the validator to check none.
	/// </summary>
	/// <remarks>
	/// The validator matches it as <see cref="Certificate.MatchEmailAddress" /> describes, as RFC 8550, Sec. 3, requires of the certificate that signs a message from the address and RFC 9787, Sec. 8.1.1, of one that a message to it is encrypted for.
	/// <see langword="null" /> binds the certificate to no address, so the caller must bind it another way.
	/// For a message to encrypt, RFC 9787, Sec. 8.1.1, also asks that the address be in the subject alternative name extension, which the caller checks with <see cref="Certificate.GetSubjectAlternativeName" />: with that extension, no emailAddress attribute of the subject matches.
	/// Only <see cref="CertificateUsage.EmailProtection" /> takes one.
	/// </remarks>
	/// <exception cref="ArgumentException">The value set is not <see langword="null" />, and <see cref="Usage" /> is not <see cref="CertificateUsage.EmailProtection" />.</exception>
	public string? EmailAddress
	{
		get;
		init
		{
			if (value is not null && Usage is not CertificateUsage.EmailProtection)
			{
				throw new ArgumentException("Only S/MIME takes a mail address.", nameof(value));
			}

			field = value;
		}
	}

	/// <summary>
	/// Gets the DER-encoded OCSP response (RFC 6960, Sec. 4.2.1) that the peer presented with its certificates for its own certificate, the first of <see cref="PresentedCertificates" />, or empty, the default, for none.
	/// </summary>
	/// <remarks>
	/// The context holds a copy.
	/// Only a validator whose <see cref="ICertificateValidator.UsesStapledOcspResponse" /> is <see langword="true" /> checks it, and reports one that it does not accept as <see cref="CertificateValidationError.InvalidOcspResponse" />;
	/// the others ignore it.
	/// </remarks>
	public ReadOnlyMemory<byte> StapledOcspResponse
	{
		get;
		init => field = value.ToArray();
	}

	/// <summary>
	/// Gets the time, on the clock of <see cref="TimeProvider" />, after which the validator must not wait for the network, or <see langword="null" /> for no deadline.
	/// </summary>
	/// <remarks>
	/// A validator that retrieves certificates, revocation lists or OCSP responses limits each retrieval to the time left until the deadline, where its platform lets it, so that a caller's own timeout, such as a handshake's, also covers the retrievals;
	/// once the deadline has passed, it retrieves nothing.
	/// <see cref="PlatformCertificateValidator" /> describes what each platform lets it do;
	/// <see cref="TrustAnchorCertificateValidator" /> cancels each retrieval at the deadline, on the clock of <see cref="TimeProvider" />, so an issuer that it could not retrieve is missing and a revocation status that it could not retrieve is unknown.
	/// The deadline does not bound the work that is not waiting for the network; a caller that must have the result by a time enforces it itself.
	/// </remarks>
	public DateTimeOffset? Deadline { get; init; }

	/// <summary>
	/// Gets the clock against which the validator measures <see cref="Deadline" />; <see cref="TimeProvider.System" /> by default.
	/// </summary>
	/// <remarks>The validator may read the clock on any thread.</remarks>
	/// <exception cref="ArgumentNullException">The value set is <see langword="null" />.</exception>
	public TimeProvider TimeProvider
	{
		get;
		init
		{
			ArgumentNullException.ThrowIfNull(value);
			field = value;
		}
	} = TimeProvider.System;
}
