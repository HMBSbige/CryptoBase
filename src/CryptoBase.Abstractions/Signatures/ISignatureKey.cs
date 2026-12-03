using System.Security.Cryptography;

namespace CryptoBase.Abstractions.Signatures;

/// <summary>
/// Defines a signing key pair, or the verification key alone, whose algorithm the caller need not know at compile time.
/// </summary>
/// <remarks>
/// <para>
/// A key signs and verifies with the signature algorithms that <see cref="Supports" /> accepts; it signs only if <see cref="IDerKey.HasPrivateKey" /> is <see langword="true" />.
/// A message is passed whole and unhashed, such as an X.509 TBSCertificate; the algorithm fixes any hashing, padding and encoding.
/// Signing takes randomness from the system where the algorithm is randomized.
/// A signature that is invalid, including one of the wrong length, verifies as <see langword="false" /> rather than throwing.
/// </para>
/// <para>
/// Outputs have lengths the instance reports, as a maximum for signatures: a longer destination receives the output at its start, and a shorter one throws before anything is written.
/// </para>
/// </remarks>
public interface ISignatureKey : IDerKey
{
	/// <summary>
	/// Determines whether the key can sign and verify with <paramref name="algorithm" />.
	/// </summary>
	/// <param name="algorithm">The signature algorithm, which need not be a defined value.</param>
	/// <returns><see langword="true" /> if the key can use <paramref name="algorithm" />; otherwise, <see langword="false" />.</returns>
	/// <exception cref="ObjectDisposedException">The instance has been disposed.</exception>
	bool Supports(SignatureAlgorithm algorithm);

	/// <summary>
	/// Gets the length of the longest signature that the key writes with <paramref name="algorithm" />.
	/// </summary>
	/// <param name="algorithm">The signature algorithm.</param>
	/// <returns>The maximum signature length, in bytes.</returns>
	/// <exception cref="ArgumentException">The key does not support <paramref name="algorithm" />.</exception>
	/// <exception cref="ObjectDisposedException">The instance has been disposed.</exception>
	int GetMaxSignatureLength(SignatureAlgorithm algorithm);

	/// <summary>
	/// Signs <paramref name="message" /> with <paramref name="algorithm" />.
	/// </summary>
	/// <remarks>On failure, <paramref name="destination" /> remains unchanged.</remarks>
	/// <param name="algorithm">The signature algorithm.</param>
	/// <param name="message">The whole message, which the algorithm hashes if it hashes at all.</param>
	/// <param name="destination">The buffer that receives the signature, at least <see cref="GetMaxSignatureLength" /> bytes long.</param>
	/// <returns>The length of the signature, in bytes.</returns>
	/// <exception cref="ArgumentException">The key does not support <paramref name="algorithm" />, or <paramref name="destination" /> is too short.</exception>
	/// <exception cref="InvalidOperationException">The instance does not hold the private key.</exception>
	/// <exception cref="CryptographicException">The key store or device that holds the private key failed to sign.</exception>
	/// <exception cref="ObjectDisposedException">The instance has been disposed.</exception>
	int Sign(SignatureAlgorithm algorithm, ReadOnlySpan<byte> message, Span<byte> destination);

	/// <summary>
	/// Verifies that <paramref name="signature" /> is a signature of <paramref name="message" /> with <paramref name="algorithm" />.
	/// </summary>
	/// <param name="algorithm">The signature algorithm.</param>
	/// <param name="message">The whole message, which the algorithm hashes if it hashes at all.</param>
	/// <param name="signature">The signature.</param>
	/// <returns><see langword="true" /> if the signature is valid; otherwise, <see langword="false" />.</returns>
	/// <exception cref="ArgumentException">The key does not support <paramref name="algorithm" />.</exception>
	/// <exception cref="ObjectDisposedException">The instance has been disposed.</exception>
	bool Verify(SignatureAlgorithm algorithm, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature);
}
