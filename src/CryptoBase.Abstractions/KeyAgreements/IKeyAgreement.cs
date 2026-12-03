namespace CryptoBase.Abstractions.KeyAgreements;

/// <summary>
/// Defines a key-agreement key pair, or the public key alone.
/// </summary>
/// <remarks>
/// <para>
/// Every instance holds a public key. One from <see cref="GenerateKey" />, <see cref="ImportPrivateKey" /> or <see cref="IDerKey{TSelf}.ImportPkcs8PrivateKey" /> also holds the private key;
/// one from <see cref="ImportPublicKey" /> or <see cref="IDerKey{TSelf}.ImportSubjectPublicKeyInfo" /> does not, has <see cref="IDerKey.HasPrivateKey" /> <see langword="false" />, can only export the public key,
/// and throws <see cref="InvalidOperationException" /> for an operation that needs the private key, whatever its arguments.
/// </para>
/// <para>
/// <see cref="IDerKey{TSelf}.ImportSubjectPublicKeyInfo" /> checks the public key as <see cref="ImportPublicKey" /> checks it, and <see cref="IDerKey{TSelf}.ImportPkcs8PrivateKey" /> the private key as <see cref="ImportPrivateKey" /> checks it.
/// </para>
/// <para>
/// Outputs have fixed lengths: a longer destination receives that many bytes at its start, and a shorter one throws before anything is written.
/// </para>
/// </remarks>
/// <typeparam name="TSelf">The implementing type.</typeparam>
public interface IKeyAgreement<TSelf> : IDerKey<TSelf> where TSelf : class, IKeyAgreement<TSelf>
{
	/// <summary>
	/// Gets the length of the private key, in bytes.
	/// </summary>
	static abstract int PrivateKeyLength { get; }

	/// <summary>
	/// Gets the length of the public key, in bytes.
	/// </summary>
	static abstract int PublicKeyLength { get; }

	/// <summary>
	/// Gets the length of the shared secret, in bytes.
	/// </summary>
	static abstract int SharedSecretLength { get; }

	/// <summary>
	/// Generates a new random key pair.
	/// </summary>
	/// <returns>An instance that holds the private key and the public key.</returns>
	static abstract TSelf GenerateKey();

	/// <summary>
	/// Imports a private key and derives its public key.
	/// </summary>
	/// <remarks>
	/// Implementation-owned key material is erased if the key is invalid.
	/// Some algorithms reject some values of the right length; for example, an elliptic curve private key must lie in [1, n − 1].
	/// <see cref="ExportPrivateKey" /> writes the same bytes back.
	/// </remarks>
	/// <param name="source">The private key, exactly <see cref="PrivateKeyLength" /> bytes long.</param>
	/// <returns>An instance that holds the private key and the public key.</returns>
	/// <exception cref="ArgumentException"><paramref name="source" /> has the wrong length or is not a valid private key.</exception>
	static abstract TSelf ImportPrivateKey(ReadOnlySpan<byte> source);

	/// <summary>
	/// Imports a public key.
	/// </summary>
	/// <remarks>
	/// The key is checked as <see cref="TryDeriveSharedSecret" /> checks a peer public key, so the import throws for a key with which every derivation would return <see langword="false" />;
	/// the implementing type documents its conditions.
	/// <see cref="ExportPublicKey" /> writes the same bytes back.
	/// </remarks>
	/// <param name="source">The public key, exactly <see cref="PublicKeyLength" /> bytes long.</param>
	/// <returns>An instance that holds only the public key.</returns>
	/// <exception cref="ArgumentException"><paramref name="source" /> has the wrong length or is not a valid public key.</exception>
	static abstract TSelf ImportPublicKey(ReadOnlySpan<byte> source);

	/// <summary>
	/// Writes the private key.
	/// </summary>
	/// <remarks>On failure, <paramref name="destination" /> remains unchanged.</remarks>
	/// <param name="destination">The output buffer.</param>
	/// <returns>The value of <see cref="PrivateKeyLength" />.</returns>
	/// <exception cref="ArgumentException"><paramref name="destination" /> is too short.</exception>
	/// <exception cref="InvalidOperationException">The instance does not hold the private key.</exception>
	/// <exception cref="ObjectDisposedException">The instance has been disposed.</exception>
	int ExportPrivateKey(Span<byte> destination);

	/// <summary>
	/// Writes the public key.
	/// </summary>
	/// <remarks>On failure, <paramref name="destination" /> remains unchanged.</remarks>
	/// <param name="destination">The output buffer.</param>
	/// <returns>The value of <see cref="PublicKeyLength" />.</returns>
	/// <exception cref="ArgumentException"><paramref name="destination" /> is too short.</exception>
	/// <exception cref="ObjectDisposedException">The instance has been disposed.</exception>
	int ExportPublicKey(Span<byte> destination);

	/// <summary>
	/// Derives the shared secret from the private key and <paramref name="peerPublicKey" />.
	/// </summary>
	/// <remarks>
	/// <para>
	/// The method returns <see langword="false" /> if <paramref name="peerPublicKey" /> does not have exactly <see cref="PublicKeyLength" /> bytes or fails a public check of the algorithm, for example because it is not a point on the curve or gives a degenerate result with every private key, or if the algorithm rejects the derived shared secret;
	/// the implementing type documents its conditions.
	/// The result depends only on <paramref name="peerPublicKey" /> and the public key of the instance, never on secret information.
	/// </para>
	/// <para>
	/// The shared secret is not uniformly random: derive keys from it with a key derivation function.
	/// It need not bind the public keys, so a protocol that relies on that binding must include both public keys in its key derivation or transcript.
	/// </para>
	/// <para>
	/// The exceptions take precedence: they are thrown even if <paramref name="peerPublicKey" /> is also unusable.
	/// <paramref name="peerPublicKey" /> may overlap <paramref name="sharedSecret" />.
	/// If the method returns <see langword="false" /> or throws, <paramref name="sharedSecret" /> remains unchanged.
	/// </para>
	/// </remarks>
	/// <param name="peerPublicKey">The public key of the other party.</param>
	/// <param name="sharedSecret">The buffer that receives the shared secret.</param>
	/// <returns><see langword="false" /> if <paramref name="peerPublicKey" /> or the derived shared secret fails the algorithm's checks; otherwise, <see langword="true" />.</returns>
	/// <exception cref="ArgumentException"><paramref name="sharedSecret" /> is too short.</exception>
	/// <exception cref="InvalidOperationException">The instance does not hold the private key.</exception>
	/// <exception cref="ObjectDisposedException">The instance has been disposed.</exception>
	bool TryDeriveSharedSecret(ReadOnlySpan<byte> peerPublicKey, Span<byte> sharedSecret);

	/// <summary>
	/// Derives the shared secret from the private key and the public key of <paramref name="peer" />.
	/// </summary>
	/// <remarks>
	/// <para>
	/// The import of <paramref name="peer" /> checked its public key as <see cref="TryDeriveSharedSecret" /> checks a peer public key, so the derivation does not fail,
	/// and it gives the result that <see cref="TryDeriveSharedSecret" /> gives for the public key of <paramref name="peer" />.
	/// As with <see cref="TryDeriveSharedSecret" />, the shared secret is not uniformly random and need not bind the public keys.
	/// <paramref name="peer" /> may hold only a public key and may be this instance.
	/// </para>
	/// <para>
	/// The exceptions take precedence in this order: the disposal of the instance, a null <paramref name="peer" />, the disposal of <paramref name="peer" />, a missing private key, which is reported whatever the length of <paramref name="sharedSecret" />, and a short <paramref name="sharedSecret" />.
	/// If the method throws, <paramref name="sharedSecret" /> remains unchanged.
	/// </para>
	/// </remarks>
	/// <param name="peer">The key of the other party.</param>
	/// <param name="sharedSecret">The buffer that receives the shared secret.</param>
	/// <returns>The value of <see cref="SharedSecretLength" />.</returns>
	/// <exception cref="ArgumentNullException"><paramref name="peer" /> is <see langword="null" />.</exception>
	/// <exception cref="ArgumentException"><paramref name="sharedSecret" /> is too short.</exception>
	/// <exception cref="InvalidOperationException">The instance does not hold the private key.</exception>
	/// <exception cref="ObjectDisposedException">The instance or <paramref name="peer" /> has been disposed.</exception>
	int DeriveSharedSecret(TSelf peer, Span<byte> sharedSecret);
}
