namespace CryptoBase.X509;

/// <summary>
/// Identifies where the certification path of a validation result ends.
/// </summary>
public enum CertificatePathEnd
{
	/// <summary>
	/// The result has no path.
	/// </summary>
	None = 0,

	/// <summary>
	/// The path ends at a trust anchor (RFC 5280, Sec. 6.1.1), whose public key the validator trusts, as <see cref="CertificateValidationResult.TrustAnchor" /> tells.
	/// The last certificate is the anchor's, whose own signature it does not rely on, or, for an anchor of a name and a key alone, the one that the anchor issued, whose signature the anchor's key verifies unless an error such as <see cref="CertificateValidationError.InvalidSignature" /> says otherwise.
	/// </summary>
	TrustAnchor = 1,

	/// <summary>
	/// The last certificate is self-signed, as a root's is, but not a trust anchor.
	/// </summary>
	UntrustedRoot = 2,

	/// <summary>
	/// The validator found no issuer of the last certificate, which is not a trust anchor: the path is partial, and the signature of the last certificate is not verified.
	/// </summary>
	MissingIssuer = 3
}
