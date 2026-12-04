namespace CryptoBase.X509;

/// <summary>
/// Identifies the type of a public key, as <see cref="SubjectPublicKeyInfo.KeyAlgorithm" /> gives it: the algorithm and, for an EC key, the curve.
/// </summary>
/// <remarks>id-ecPublicKey serves ECDSA and ECDH alike (RFC 5480, Sec. 2.1.1), so the member names the curve.</remarks>
public enum PublicKeyAlgorithm
{
	/// <summary>
	/// A key of another algorithm or curve, or with parameters that the importers of the package refuse.
	/// </summary>
	Unknown = 0,

	/// <summary>
	/// An RSA key under rsaEncryption (RFC 8017, Appendix A.1), which allows RSASSA-PKCS1-v1_5 and RSASSA-PSS.
	/// </summary>
	Rsa = 1,

	/// <summary>
	/// An RSA key under id-RSASSA-PSS (RFC 4055, Sec. 1.2), which allows RSASSA-PSS alone.
	/// </summary>
	RsaPss = 2,

	/// <summary>
	/// An EC key on the curve P-256, secp256r1 (RFC 5480, Sec. 2.1.1.1), for ECDSA or ECDH.
	/// </summary>
	EcP256 = 3,

	/// <summary>
	/// An EC key on the curve P-384, secp384r1 (RFC 5480, Sec. 2.1.1.1), for ECDSA or ECDH.
	/// </summary>
	EcP384 = 4,

	/// <summary>
	/// An EC key on the curve P-521, secp521r1 (RFC 5480, Sec. 2.1.1.1), for ECDSA or ECDH.
	/// </summary>
	EcP521 = 5,

	/// <summary>
	/// An EC key on the curve of SM2, 1.2.156.10197.1.301 (GB/T 35275-2017).
	/// </summary>
	SM2 = 6,

	/// <summary>
	/// An Ed25519 key (RFC 8410).
	/// </summary>
	Ed25519 = 7,

	/// <summary>
	/// An Ed448 key (RFC 8410).
	/// </summary>
	Ed448 = 8,

	/// <summary>
	/// An ML-DSA-44 key (RFC 9881).
	/// </summary>
	MLDsa44 = 9,

	/// <summary>
	/// An ML-DSA-65 key (RFC 9881).
	/// </summary>
	MLDsa65 = 10,

	/// <summary>
	/// An ML-DSA-87 key (RFC 9881).
	/// </summary>
	MLDsa87 = 11,

	/// <summary>
	/// An ML-KEM-512 key (RFC 9935), which encapsulates keys and cannot sign.
	/// </summary>
	MLKem512 = 12,

	/// <summary>
	/// An ML-KEM-768 key (RFC 9935), which encapsulates keys and cannot sign.
	/// </summary>
	MLKem768 = 13,

	/// <summary>
	/// An ML-KEM-1024 key (RFC 9935), which encapsulates keys and cannot sign.
	/// </summary>
	MLKem1024 = 14,

	/// <summary>
	/// An X25519 key (RFC 8410), which agrees on keys and cannot sign.
	/// </summary>
	X25519 = 15,

	/// <summary>
	/// An X448 key (RFC 8410), which agrees on keys and cannot sign.
	/// </summary>
	X448 = 16
}

internal static class PublicKeyAlgorithmExtensions
{
	extension(PublicKeyAlgorithm algorithm)
	{
		// A key that encapsulates or agrees on keys, so that it cannot sign: its name, the length of its subjectPublicKey (FIPS 203, Sec. 8; RFC 7748, Sec. 5) and the key usage that it needs (RFC 9935, Sec. 5; RFC 8410, Sec. 5); null for any other key.
		public (string Name, int Length, X509KeyUsageFlags KeyUsage)? EstablishmentKey => algorithm switch
		{
			PublicKeyAlgorithm.MLKem512 => ("ML-KEM-512", 800, X509KeyUsageFlags.KeyEncipherment),
			PublicKeyAlgorithm.MLKem768 => ("ML-KEM-768", 1184, X509KeyUsageFlags.KeyEncipherment),
			PublicKeyAlgorithm.MLKem1024 => ("ML-KEM-1024", 1568, X509KeyUsageFlags.KeyEncipherment),
			PublicKeyAlgorithm.X25519 => ("X25519", 32, X509KeyUsageFlags.KeyAgreement),
			PublicKeyAlgorithm.X448 => ("X448", 56, X509KeyUsageFlags.KeyAgreement),
			_ => null
		};
	}
}
