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
	EmailProtection = 3
}

// A KeyPurposeId of an extended key usage extension (RFC 5280, Sec. 4.2.1.12): the dotted-decimal object identifier, its ASN.1 name and the Oid, made once with the constructor that skips the friendly-name lookup of Oid(string).
internal sealed class KeyPurpose(string id, string name)
{
	public static readonly KeyPurpose ServerAuthentication = new(ExtendedKeyUsage.ServerAuthentication, "id-kp-serverAuth");
	public static readonly KeyPurpose ClientAuthentication = new(ExtendedKeyUsage.ClientAuthentication, "id-kp-clientAuth");
	public static readonly KeyPurpose EmailProtection = new(ExtendedKeyUsage.EmailProtection, "id-kp-emailProtection");

	public string Id { get; } = id;

	public string Name { get; } = name;

	public Oid Oid { get; } = new(id, null);
}

internal static class CertificateUsageExtensions
{
	extension(CertificateUsage usage)
	{
		// The KeyPurposeId that the usage needs of an extended key usage extension.
		public KeyPurpose KeyPurpose => usage switch
		{
			CertificateUsage.ServerAuthentication => KeyPurpose.ServerAuthentication,
			CertificateUsage.ClientAuthentication => KeyPurpose.ClientAuthentication,
			CertificateUsage.EmailProtection => KeyPurpose.EmailProtection,
			_ => throw new UnreachableException()
		};

		// RFC 8550, Sec. 4.4.4: anyExtendedKeyUsage in the peer's certificate stands for id-kp-emailProtection.
		public bool AcceptsAnyExtendedKeyUsage => usage is CertificateUsage.EmailProtection;

		// TLS authenticates a peer by its signature (RFC 8446, Sec. 4.4.2.2; RFC 9935, Sec. 1.1), so only S/MIME takes a key that encapsulates or agrees on keys.
		public bool AllowsKeysThatCannotSign => usage is CertificateUsage.EmailProtection;
	}
}
