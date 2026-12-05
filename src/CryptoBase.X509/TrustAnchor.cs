namespace CryptoBase.X509;

/// <summary>
/// Represents a trust anchor of certification paths (RFC 5280, Sec. 6.1.1 (d)): the name and the public key of a certification authority that the caller trusts, with the certificate that gives them or without one.
/// </summary>
/// <remarks>
/// <para>
/// An anchor of a certificate is held to that certificate: <see cref="TrustAnchorCertificateValidator" /> checks its validity period and its extensions as it does those of the other certificates of a path, and ends a path with it.
/// An anchor of a name and a key alone is trusted as RFC 5280, Sec. 6.1.1 (d), has it, whenever and for whatever the key signs:
/// that suits an anchor that comes without a certificate, such as a key that a DANE TLSA record pins (RFC 7671, Sec. 5.2.3), under the issuer names of the certificates presented, or a TrustAnchorInfo (RFC 5914) with a certPath whose constraints the caller applies itself, such as its pathLenConstraint with <see cref="TrustAnchorCertificateValidator.MaxPathLength" />,
/// and a root whose certificate has expired or restricts more than the caller means, as root programs trust a root by its name and key.
/// </para>
/// <para>
/// An anchor does not change once it is made, so one instance serves any number of validators and threads.
/// </para>
/// </remarks>
public sealed class TrustAnchor
{
	/// <summary>
	/// Initializes a trust anchor that is a certificate, to whose validity period and extensions a validator holds it.
	/// </summary>
	/// <param name="certificate">The certificate, whose subject and key are those of the anchor; its own signature is not verified.</param>
	/// <exception cref="ArgumentNullException"><paramref name="certificate" /> is <see langword="null" />.</exception>
	public TrustAnchor(Certificate certificate)
	{
		ArgumentNullException.ThrowIfNull(certificate);

		Certificate = certificate;
		Subject = certificate.Subject;
		PublicKeyInfo = certificate.PublicKeyInfo;
	}

	/// <summary>
	/// Initializes a trust anchor that is a name and a key alone.
	/// </summary>
	/// <param name="subject">The DER-encoded Name of the anchor, which the certificates that it issues have as their issuer, byte for byte, and which must not be empty; the anchor holds a copy.</param>
	/// <param name="publicKeyInfo">The key of the anchor, such as <see cref="Certificate.PublicKeyInfo" /> of a certificate of the authority.</param>
	/// <exception cref="ArgumentNullException"><paramref name="publicKeyInfo" /> is <see langword="null" />.</exception>
	/// <exception cref="ArgumentException"><paramref name="subject" /> is not a DER-encoded Name or is empty.</exception>
	public TrustAnchor(ReadOnlySpan<byte> subject, SubjectPublicKeyInfo publicKeyInfo)
	{
		ArgumentNullException.ThrowIfNull(publicKeyInfo);

		byte[] name = CertificateBuilder.CopyName(subject, nameof(subject));

		if (X509Name.IsEmpty(name))
		{
			throw new ArgumentException("The subject name is empty.", nameof(subject));
		}

		Subject = name;
		PublicKeyInfo = publicKeyInfo;
	}

	/// <summary>
	/// Gets the certificate that the anchor is, or <see langword="null" /> for an anchor that is a name and a key alone.
	/// </summary>
	public Certificate? Certificate { get; }

	/// <summary>
	/// Gets the DER-encoded Name of the anchor.
	/// </summary>
	public ReadOnlyMemory<byte> Subject { get; }

	/// <summary>
	/// Gets the key of the anchor, which verifies the certificates that it issues.
	/// </summary>
	public SubjectPublicKeyInfo PublicKeyInfo { get; }

	// The certificate, or for an anchor without one a version 1 certificate of its name and key that nothing signed.
	// A validator reads the name and the key of an issuer from a certificate, as for a CRL or an OCSP response, so the anchor is carried as one, which a version 1 certificate does without an extension to check;
	// the validator checks nothing else of it, and it is neither reported nor matched with a certificate that a peer presents.
	internal Certificate GetCarrier()
	{
		if (Certificate is { } certificate)
		{
			return certificate;
		}

		ReadOnlySpan<byte> algorithm = PublicKeyInfo.Algorithm.Encoded.Span;
		AsnWriter writer = new(AsnEncodingRules.DER);

		using (writer.PushSequence())
		{
			using (writer.PushSequence())
			{
				writer.WriteInteger(1);
				writer.WriteEncodedValue(algorithm);
				writer.WriteEncodedValue(Subject.Span);

				using (writer.PushSequence())
				{
					writer.WriteUtcTime(DateTimeOffset.UnixEpoch);
					writer.WriteGeneralizedTime(DateTimeOffset.MaxValue, omitFractionalSeconds: true);
				}

				writer.WriteEncodedValue(Subject.Span);
				writer.WriteEncodedValue(PublicKeyInfo.Encoded.Span);
			}

			writer.WriteEncodedValue(algorithm);
			writer.WriteBitString([]);
		}

		return Certificate.Read(writer.Encode());
	}
}
