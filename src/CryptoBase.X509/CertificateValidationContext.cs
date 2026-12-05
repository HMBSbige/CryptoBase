using System.Runtime.InteropServices;

namespace CryptoBase.X509;

/// <summary>
/// Describes the certificates that a peer presented and what they are for.
/// </summary>
public sealed class CertificateValidationContext
{
	/// <summary>
	/// Initializes a context for a usage that <see cref="CertificateUsage" /> names.
	/// </summary>
	/// <param name="presentedCertificates">The certificates as the peer presented them, its own first; the context holds a copy of the list.</param>
	/// <param name="usage">What the certificate authenticates.</param>
	/// <exception cref="ArgumentNullException"><paramref name="presentedCertificates" /> is <see langword="null" />.</exception>
	/// <exception cref="ArgumentException"><paramref name="presentedCertificates" /> is empty or holds <see langword="null" />, or <paramref name="usage" /> is <see cref="CertificateUsage.Other" />, which names no purpose.</exception>
	/// <exception cref="ArgumentOutOfRangeException"><paramref name="usage" /> is not defined.</exception>
	public CertificateValidationContext(IReadOnlyList<Certificate> presentedCertificates, CertificateUsage usage)
	{
		PresentedCertificates = Copy(presentedCertificates);
		Usage = usage;
		Purpose = usage switch
		{
			CertificateUsage.ServerAuthentication => KeyPurposeId.ServerAuthentication,
			CertificateUsage.ClientAuthentication => KeyPurposeId.ClientAuthentication,
			CertificateUsage.EmailProtection => KeyPurposeId.EmailProtection,
			CertificateUsage.Other => throw new ArgumentException("A usage that the enumeration does not name is given by its key purpose.", nameof(usage)),
			_ => throw new ArgumentOutOfRangeException(nameof(usage), usage, "The usage is not defined.")
		};
	}

	/// <summary>
	/// Initializes a context for a key purpose, the KeyPurposeId of an extended key usage extension (RFC 5280, Sec. 4.2.1.12), such as id-kp-codeSigning, 1.3.6.1.5.5.7.3.3, or id-kp-timeStamping, 1.3.6.1.5.5.7.3.8.
	/// </summary>
	/// <remarks>
	/// <para>
	/// A purpose that <see cref="CertificateUsage" /> names gives that usage, as the other constructor does, and any other gives <see cref="CertificateUsage.Other" />.
	/// For that, <see cref="TrustAnchorCertificateValidator" /> applies the rules of RFC 5280 that do not depend on the purpose, and not the profile of an application.
	/// An extended key usage extension, in the peer's certificate and in each certificate that issues another in the path, must have the purpose or anyExtendedKeyUsage, with which a CA does not restrict the purposes, and a certificate without the extension is not restricted.
	/// The key of the peer's certificate may be one that signs or one that establishes keys.
	/// The context takes a <see cref="HostName" /> or an <see cref="EmailAddress" />, though not both.
	/// </para>
	/// <para>
	/// What depends on the purpose is for the caller to check on the <see cref="CertificateValidationResult.Path" /> of the result.
	/// It includes whether the peer's certificate has the extension with the purpose itself, as code signing and time stamping (RFC 3161, Sec. 2.3) require, with <see cref="Certificate.GetExtendedKeyUsage" />.
	/// So does whether its <see cref="Certificate.KeyUsage" /> is consistent with the purpose, as RFC 5280, Sec. 4.2.1.12, itself requires, which the validators do not check for a key that signs.
	/// So does the type of its key, with <see cref="SubjectPublicKeyInfo.KeyAlgorithm" />.
	/// </para>
	/// </remarks>
	/// <param name="presentedCertificates">The certificates as the peer presented them, its own first; the context holds a copy of the list.</param>
	/// <param name="keyPurpose">The purpose that the certificate is for, as a dotted-decimal object identifier, such as those of <see cref="ExtendedKeyUsage" />.</param>
	/// <exception cref="ArgumentNullException"><paramref name="presentedCertificates" /> or <paramref name="keyPurpose" /> is <see langword="null" />.</exception>
	/// <exception cref="ArgumentException"><paramref name="presentedCertificates" /> is empty or holds <see langword="null" />, or <paramref name="keyPurpose" /> is not an object identifier or is <see cref="ExtendedKeyUsage.AnyExtendedKeyUsage" />, which is no purpose.</exception>
	public CertificateValidationContext(IReadOnlyList<Certificate> presentedCertificates, string keyPurpose)
	{
		PresentedCertificates = Copy(presentedCertificates);
		ArgumentNullException.ThrowIfNull(keyPurpose);

		(Usage, Purpose) = keyPurpose switch
		{
			ExtendedKeyUsage.ServerAuthentication => (CertificateUsage.ServerAuthentication, KeyPurposeId.ServerAuthentication),
			ExtendedKeyUsage.ClientAuthentication => (CertificateUsage.ClientAuthentication, KeyPurposeId.ClientAuthentication),
			ExtendedKeyUsage.EmailProtection => (CertificateUsage.EmailProtection, KeyPurposeId.EmailProtection),
			ExtendedKeyUsage.AnyExtendedKeyUsage => throw new ArgumentException("anyExtendedKeyUsage is not a purpose that a certificate can be validated for.", nameof(keyPurpose)),
			_ => (CertificateUsage.Other, CreatePurpose(keyPurpose))
		};
	}

	/// <summary>
	/// Gets the certificates as the peer presented them, its own first.
	/// </summary>
	/// <remarks>The others may be in any order and include certificates that the path does not need.</remarks>
	public IReadOnlyList<Certificate> PresentedCertificates { get; }

	/// <summary>
	/// Gets what the certificate authenticates, or <see cref="CertificateUsage.Other" /> for a <see cref="KeyPurpose" /> that <see cref="CertificateUsage" /> does not name.
	/// </summary>
	public CertificateUsage Usage { get; }

	/// <summary>
	/// Gets the purpose that the certificate is for, the KeyPurposeId that an extended key usage extension needs for it, as a dotted-decimal object identifier.
	/// </summary>
	/// <remarks>For a <see cref="Usage" /> that <see cref="CertificateUsage" /> names, it is the purpose of that usage, such as <see cref="ExtendedKeyUsage.ServerAuthentication" />.</remarks>
	public string KeyPurpose => Purpose.Id;

	/// <summary>
	/// Gets the DNS name or IP address that the certificate must identify, or <see langword="null" /> for the validator to check no identity.
	/// </summary>
	/// <remarks>
	/// <see langword="null" /> does not authenticate the peer: a result that accepts the certificates then says nothing about whom the peer's certificate identifies, so the caller must bind the identity another way, such as a server that authorizes the client's certificate itself or an expected digest from a trusted source.
	/// S/MIME takes no host name, so <see cref="CertificateUsage.EmailProtection" /> requires <see langword="null" />, and a context takes no host name with an <see cref="EmailAddress" />.
	/// </remarks>
	/// <exception cref="ArgumentException">The value set is not <see langword="null" />, and <see cref="Usage" /> is <see cref="CertificateUsage.EmailProtection" /> or <see cref="EmailAddress" /> is set.</exception>
	public string? HostName
	{
		get;
		init
		{
			if (value is not null)
			{
				if (Usage is CertificateUsage.EmailProtection)
				{
					throw new ArgumentException("S/MIME takes no host name.", nameof(value));
				}

				ThrowIfSet(EmailAddress, nameof(value));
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
	/// TLS identifies no peer by a mail address, so <see cref="CertificateUsage.ServerAuthentication" /> and <see cref="CertificateUsage.ClientAuthentication" /> require <see langword="null" />, and a context takes no mail address with a <see cref="HostName" />.
	/// </remarks>
	/// <exception cref="ArgumentException">The value set is not <see langword="null" />, and <see cref="Usage" /> is <see cref="CertificateUsage.ServerAuthentication" /> or <see cref="CertificateUsage.ClientAuthentication" />, or <see cref="HostName" /> is set.</exception>
	public string? EmailAddress
	{
		get;
		init
		{
			if (value is not null)
			{
				if (Usage.IsTls)
				{
					throw new ArgumentException("TLS takes no mail address.", nameof(value));
				}

				ThrowIfSet(HostName, nameof(value));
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

	// The purpose of KeyPurpose, with its name for a message.
	internal KeyPurposeId Purpose { get; }

	private static IReadOnlyList<Certificate> Copy(IReadOnlyList<Certificate> presentedCertificates)
	{
		ArgumentNullException.ThrowIfNull(presentedCertificates);

		Certificate[] copy = [.. presentedCertificates];

		if (copy.Length is 0 || Array.IndexOf(copy, null) >= 0)
		{
			throw new ArgumentException("The presented certificates must include at least one certificate and no null.", nameof(presentedCertificates));
		}

		return ImmutableCollectionsMarshal.AsImmutableArray(copy);
	}

	private static KeyPurposeId CreatePurpose(string keyPurpose)
	{
		try
		{
			new AsnWriter(AsnEncodingRules.DER).WriteObjectIdentifier(keyPurpose);
		}
		catch (ArgumentException e)
		{
			throw new ArgumentException("The key purpose is not an object identifier in dotted decimal.", nameof(keyPurpose), e);
		}

		return new KeyPurposeId(keyPurpose, keyPurpose);
	}

	// A context checks one identity, so its other one must not be set.
	private static void ThrowIfSet(string? other, string paramName)
	{
		if (other is not null)
		{
			throw new ArgumentException("A context takes a host name or a mail address, not both.", paramName);
		}
	}
}
