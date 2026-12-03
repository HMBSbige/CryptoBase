namespace CryptoBase.KeyAgreements.Xdh;

/// <summary>
/// Provides the X448 Diffie–Hellman function over Curve448 (RFC 7748).
/// </summary>
/// <remarks>
/// <para>
/// Every 56-byte value except the eight that clamp to 4L is a valid private key; <see cref="ImportPrivateKey" /> throws for those, whose public key would be 0.
/// A private key is clamped when used, and <see cref="ExportPrivateKey" /> writes back the bytes that were imported.
/// The public key and the shared secret are 56-byte little-endian u-coordinates.
/// </para>
/// <para>
/// A peer public key of 56 bytes is accepted in any encoding: all its bits count, and a u-coordinate of the field prime or more is reduced, as RFC 7748 requires.
/// <see cref="TryDeriveSharedSecret" /> returns <see langword="false" /> if the peer public key has the wrong length or the shared secret is all zeros, as it is for a point of small order.
/// Exports and derivations may run concurrently on one instance.
/// </para>
/// </remarks>
public sealed class X448 : IKeyAgreement<X448>
{
	private X448Key _key;
	private bool _disposed;

	private X448() { }

	/// <inheritdoc />
	public static int PrivateKeyLength => X448Key.PrivateKeyLength;

	/// <inheritdoc />
	public static int PublicKeyLength => X448Key.PublicKeyLength;

	/// <inheritdoc />
	public static int SharedSecretLength => X448Key.SharedSecretLength;

	/// <inheritdoc />
	public static X448 GenerateKey()
	{
		X448 x448 = new();
		x448._key.GenerateKey();
		return x448;
	}

	/// <inheritdoc />
	public static X448 ImportPrivateKey(ReadOnlySpan<byte> source)
	{
		X448 x448 = new();
		x448._key.ImportPrivateKey(source);
		return x448;
	}

	/// <inheritdoc />
	public int ExportPrivateKey(Span<byte> destination)
	{
		ObjectDisposedException.ThrowIf(_disposed, this);
		return _key.ExportPrivateKey(destination);
	}

	/// <inheritdoc />
	public int ExportPublicKey(Span<byte> destination)
	{
		ObjectDisposedException.ThrowIf(_disposed, this);
		return _key.ExportPublicKey(destination);
	}

	/// <inheritdoc />
	public bool TryDeriveSharedSecret(ReadOnlySpan<byte> peerPublicKey, Span<byte> sharedSecret)
	{
		ObjectDisposedException.ThrowIf(_disposed, this);
		return _key.TryDeriveSharedSecret(peerPublicKey, sharedSecret);
	}

	/// <inheritdoc />
	public void Dispose()
	{
		if (_disposed)
		{
			return;
		}

		_key.Clear();
		_disposed = true;
	}
}
