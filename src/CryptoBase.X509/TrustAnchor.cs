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
/// An anchor of a <see cref="MerkleTreeAuthority" /> is a Merkle Tree CA (draft-ietf-plants-merkle-tree-certs-09), whose key signs subtrees of its issuance logs and never a certificate (Sec. 5.4).
/// It is the only way to trust one: an anchor of its certificate, or of its name and its key, would let the key sign certificates that no log has.
/// The other constructors do not refuse such a certificate, as a result may report any certificate as the end of a path, but <see cref="TrustAnchorCertificateValidator" /> accepts no path that ends at the anchor.
/// </para>
/// <para>
/// An anchor may have a trust anchor ID (draft-ietf-tls-trust-anchor-ids-08), by which a relying party tells its peer that it trusts the anchor, as <see cref="ICertificateValidator.GetTrustAnchorIds" /> describes.
/// The ID plays no part in the validation of a path.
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
	/// <param name="id">The trust anchor ID that names the anchor, or <see langword="null" /> for the one that its subject is, if it is one.</param>
	/// <exception cref="ArgumentNullException"><paramref name="certificate" /> is <see langword="null" />.</exception>
	public TrustAnchor(Certificate certificate, TrustAnchorId? id = null)
	{
		ArgumentNullException.ThrowIfNull(certificate);

		Certificate = certificate;
		Subject = certificate.Subject;
		PublicKeyInfo = certificate.PublicKeyInfo;
		Id = id ?? FindId(Subject);
	}

	/// <summary>
	/// Initializes a trust anchor that is a name and a key alone.
	/// </summary>
	/// <param name="subject">The DER-encoded Name of the anchor, which the certificates that it issues have as their issuer, byte for byte, and which must not be empty; the anchor holds a copy.</param>
	/// <param name="publicKeyInfo">The key of the anchor, such as <see cref="Certificate.PublicKeyInfo" /> of a certificate of the authority.</param>
	/// <param name="id">The trust anchor ID that names the anchor, or <see langword="null" /> for the one that <paramref name="subject" /> is, if it is one.</param>
	/// <exception cref="ArgumentNullException"><paramref name="publicKeyInfo" /> is <see langword="null" />.</exception>
	/// <exception cref="ArgumentException"><paramref name="subject" /> is not a DER-encoded Name or is empty.</exception>
	public TrustAnchor(ReadOnlySpan<byte> subject, SubjectPublicKeyInfo publicKeyInfo, TrustAnchorId? id = null)
	{
		ArgumentNullException.ThrowIfNull(publicKeyInfo);

		byte[] name = CertificateBuilder.CopyName(subject, nameof(subject));

		if (X509Name.IsEmpty(name))
		{
			throw new ArgumentException("The subject name is empty.", nameof(subject));
		}

		Subject = name;
		PublicKeyInfo = publicKeyInfo;
		Id = id ?? FindId(Subject);
	}

	/// <summary>
	/// Initializes a trust anchor that is a Merkle Tree CA, with its certificate if it has one.
	/// </summary>
	/// <param name="authority">The CA, whose name is its ID as a distinguished name.</param>
	/// <exception cref="ArgumentNullException"><paramref name="authority" /> is <see langword="null" />.</exception>
	public TrustAnchor(MerkleTreeAuthority authority)
	{
		ArgumentNullException.ThrowIfNull(authority);

		MerkleTreeAuthority = authority;
		Certificate = authority.Certificate;
		Subject = authority.Subject;
		PublicKeyInfo = authority.PublicKeyInfo;
		Id = authority.Id;
	}

	/// <summary>
	/// Gets the Merkle Tree CA that the anchor is, or <see langword="null" /> for an anchor whose key signs certificates.
	/// </summary>
	public MerkleTreeAuthority? MerkleTreeAuthority { get; }

	/// <summary>
	/// Gets the trust anchor ID of the anchor, or <see langword="null" /> if it has none.
	/// </summary>
	public TrustAnchorId? Id { get; }

	/// <summary>
	/// Gets the certificate of the anchor, or <see langword="null" /> for an anchor without one.
	/// </summary>
	public Certificate? Certificate { get; }

	/// <summary>
	/// Gets the DER-encoded Name of the anchor.
	/// </summary>
	public ReadOnlyMemory<byte> Subject { get; }

	/// <summary>
	/// Gets the key of the anchor, which verifies the certificates that it issues, or for a Merkle Tree CA the subtrees that it signs.
	/// </summary>
	public SubjectPublicKeyInfo PublicKeyInfo { get; }

	// The certificate, or for an anchor without one a certificate of its name and key that nothing signed.
	// A validator reads the name and the key of an issuer from a certificate, as for a CRL or an OCSP response, so the anchor is carried as one;
	// the validator checks nothing else of it, and it is neither reported nor matched with a certificate that a peer presents.
	internal Certificate GetCarrier()
	{
		return MerkleTreeAuthority?.GetCarrier() ?? Certificate ?? UnsignedCertificate.Create(Subject.Span, PublicKeyInfo, []);
	}

	// The ID that a name is, or null.
	internal static TrustAnchorId? FindId(ReadOnlyMemory<byte> subject)
	{
		return TrustAnchorId.TryDecodeName(subject.Span, out TrustAnchorId? id) ? id : null;
	}
}
