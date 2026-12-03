namespace CryptoBase.Abstractions;

/// <summary>
/// Defines a key that exports its standard DER encodings: the public key as an X.509 SubjectPublicKeyInfo and the private key as PKCS #8.
/// </summary>
/// <remarks>
/// <para>
/// Every instance holds a public key. One whose <see cref="HasPrivateKey" /> is <see langword="false" />, or whose private key is not exportable, throws <see cref="InvalidOperationException" /> for <see cref="Pkcs8PrivateKeyLength" /> and <see cref="ExportPkcs8PrivateKey" />.
/// An export writes as many bytes as the matching length property gives: a longer destination receives them at its start, and a shorter one throws before anything is written.
/// </para>
/// <para>
/// Disposal erases the key material and is idempotent; subsequent instance operations other than disposal throw <see cref="ObjectDisposedException" />.
/// Implementations allow concurrent calls on one instance; the caller disposes the instance only once no other call on it is running.
/// </para>
/// </remarks>
public interface IDerKey : IDisposable
{
	/// <summary>
	/// Gets a value that indicates whether the instance holds the private key.
	/// </summary>
	/// <exception cref="ObjectDisposedException">The instance has been disposed.</exception>
	bool HasPrivateKey { get; }

	/// <summary>
	/// Gets the length of the SubjectPublicKeyInfo that <see cref="ExportSubjectPublicKeyInfo" /> writes, in bytes.
	/// </summary>
	/// <exception cref="ObjectDisposedException">The instance has been disposed.</exception>
	int SubjectPublicKeyInfoLength { get; }

	/// <summary>
	/// Gets the length of the PKCS #8 private key that <see cref="ExportPkcs8PrivateKey" /> writes, in bytes.
	/// </summary>
	/// <exception cref="InvalidOperationException">The instance does not hold the private key, or the private key is not exportable.</exception>
	/// <exception cref="ObjectDisposedException">The instance has been disposed.</exception>
	int Pkcs8PrivateKeyLength { get; }

	/// <summary>
	/// Writes the public key as a DER-encoded X.509 SubjectPublicKeyInfo (RFC 5280).
	/// </summary>
	/// <remarks>On failure, <paramref name="destination" /> remains unchanged.</remarks>
	/// <param name="destination">The output buffer.</param>
	/// <returns>The value of <see cref="SubjectPublicKeyInfoLength" />.</returns>
	/// <exception cref="ArgumentException"><paramref name="destination" /> is too short.</exception>
	/// <exception cref="ObjectDisposedException">The instance has been disposed.</exception>
	int ExportSubjectPublicKeyInfo(Span<byte> destination);

	/// <summary>
	/// Writes the private key as a DER-encoded PKCS #8 PrivateKeyInfo (RFC 5958).
	/// </summary>
	/// <remarks>On failure, <paramref name="destination" /> remains unchanged.</remarks>
	/// <param name="destination">The output buffer.</param>
	/// <returns>The value of <see cref="Pkcs8PrivateKeyLength" />.</returns>
	/// <exception cref="ArgumentException"><paramref name="destination" /> is too short.</exception>
	/// <exception cref="InvalidOperationException">The instance does not hold the private key, or the private key is not exportable, whatever the length of <paramref name="destination" />.</exception>
	/// <exception cref="ObjectDisposedException">The instance has been disposed.</exception>
	int ExportPkcs8PrivateKey(Span<byte> destination);
}
