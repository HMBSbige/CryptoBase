namespace CryptoBase.Abstractions;

/// <summary>
/// Defines a key that can be imported from its standard DER encodings.
/// </summary>
/// <remarks>
/// An import checks the key, so an instance never holds a key that the algorithm rejects.
/// The implementing type documents the AlgorithmIdentifiers, key forms and checks that it accepts.
/// </remarks>
/// <typeparam name="TSelf">The implementing type.</typeparam>
public interface IDerKey<out TSelf> : IDerKey where TSelf : class, IDerKey<TSelf>
{
	/// <summary>
	/// Imports a public key from a DER-encoded X.509 SubjectPublicKeyInfo (RFC 5280).
	/// </summary>
	/// <param name="source">The SubjectPublicKeyInfo, with nothing after it.</param>
	/// <returns>An instance that holds only the public key.</returns>
	/// <exception cref="ArgumentException"><paramref name="source" /> is not valid DER, is for a different algorithm, or holds an invalid public key.</exception>
	static abstract TSelf ImportSubjectPublicKeyInfo(ReadOnlySpan<byte> source);

	/// <summary>
	/// Imports a private key from a DER-encoded PKCS #8 PrivateKeyInfo or OneAsymmetricKey (RFC 5958).
	/// </summary>
	/// <remarks>
	/// Version 1 (PrivateKeyInfo) and version 2 (OneAsymmetricKey) are accepted, version 2 with or without the public key, which must be the one that the private key gives.
	/// Attributes are skipped once their structure parses as DER, each value as a TLV of any type.
	/// The private key is validated before use, and implementation-owned key material is erased if the encoding or the key is invalid.
	/// </remarks>
	/// <param name="source">The PrivateKeyInfo or OneAsymmetricKey, with nothing after it.</param>
	/// <returns>An instance that holds the private key and the public key.</returns>
	/// <exception cref="ArgumentException"><paramref name="source" /> is not valid DER, is for a different algorithm, holds an invalid private key, or holds a public key that does not match the private key.</exception>
	static abstract TSelf ImportPkcs8PrivateKey(ReadOnlySpan<byte> source);
}
