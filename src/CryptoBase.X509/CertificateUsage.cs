namespace CryptoBase.X509;

/// <summary>
/// Identifies what a peer's certificate authenticates.
/// </summary>
public enum CertificateUsage
{
	/// <summary>
	/// A server to a client, the extended key usage id-kp-serverAuth.
	/// </summary>
	ServerAuthentication = 1,

	/// <summary>
	/// A client to a server, the extended key usage id-kp-clientAuth.
	/// </summary>
	ClientAuthentication = 2,

	/// <summary>
	/// The sender or a recipient of an S/MIME message, which signs it or to whom it is encrypted, the extended key usage id-kp-emailProtection.
	/// </summary>
	/// <remarks>The validators check the address of the message, as RFC 8550, Sec. 3, requires, only if <see cref="CertificateValidationContext.EmailAddress" /> is set; <see cref="CertificateValidationContext.HostName" /> is not allowed.</remarks>
	EmailProtection = 3,

	/// <summary>
	/// A purpose that the enumeration does not name, such as code signing or time stamping, which <see cref="CertificateValidationContext.KeyPurpose" /> gives.
	/// </summary>
	/// <remarks>
	/// Only the constructor of <see cref="CertificateValidationContext" /> that takes a key purpose gives a context this usage; its remarks describe what the validators then check.
	/// </remarks>
	Other = 4
}

// A KeyPurposeId of an extended key usage extension (RFC 5280, Sec. 4.2.1.12): the dotted-decimal object identifier, its ASN.1 name, or the identifier again for one that the package does not name, and the Oid, made once with the constructor that skips the friendly-name lookup of Oid(string).
internal sealed class KeyPurposeId(string id, string name)
{
	public static readonly KeyPurposeId ServerAuthentication = new(ExtendedKeyUsage.ServerAuthentication, "id-kp-serverAuth");
	public static readonly KeyPurposeId ClientAuthentication = new(ExtendedKeyUsage.ClientAuthentication, "id-kp-clientAuth");
	public static readonly KeyPurposeId EmailProtection = new(ExtendedKeyUsage.EmailProtection, "id-kp-emailProtection");

	public string Id { get; } = id;

	public string Name { get; } = name;

	public Oid Oid { get; } = new(id, null);
}

internal static class CertificateUsageExtensions
{
	extension(CertificateUsage usage)
	{
		// Whether the usage is one of TLS, which needs more of the peer's certificate than the others.
		// It needs the purpose itself, where anyExtendedKeyUsage stands for it in S/MIME (RFC 8550, Sec. 4.4.4) and for any other purpose (RFC 5280, Sec. 4.2.1.12).
		// It needs a key that signs (RFC 8446, Sec. 4.4.2.2; RFC 9935, Sec. 1.1), where the others also take one that encapsulates or agrees on keys.
		public bool IsTls => usage is CertificateUsage.ServerAuthentication or CertificateUsage.ClientAuthentication;
	}
}
