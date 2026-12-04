namespace CryptoBase.KeyAgreements.Xdh;

/// <summary>
/// Provides the X25519 Diffie–Hellman function over Curve25519 (RFC 7748).
/// </summary>
/// <remarks>
/// <para>
/// Every 32-byte value is a valid private key.
/// It is clamped when used, and <see cref="ExportPrivateKey" /> writes back the bytes that were imported; <see cref="GenerateKey" /> gives a clamped one, as RFC 8410, Appendix A, expects of a PKCS #8 encoding.
/// The public key and the shared secret are 32-byte little-endian u-coordinates.
/// </para>
/// <para>
/// A public key of 32 bytes is accepted in any encoding: the most significant bit is ignored and a u-coordinate of the field prime or more is reduced, as RFC 7748 requires.
/// Only a point of small order, which gives an all-zero shared secret, is rejected: <see cref="ImportPublicKey" /> and <see cref="ImportSubjectPublicKeyInfo" /> throw for it, and <see cref="TryDeriveSharedSecret" /> returns <see langword="false" /> for it as for a peer public key of the wrong length.
/// An imported public key is kept as given, and <see cref="ExportPublicKey" /> writes it back.
/// Exports and derivations may run concurrently on one instance.
/// </para>
/// <para>
/// The DER encodings are those of RFC 8410, with the parameters of the algorithm identifier absent.
/// A PKCS #8 export holds the private key alone in a version 1 PrivateKeyInfo.
/// A PKCS #8 import rejects a public key other than the canonical one that the private key gives.
/// </para>
/// </remarks>
public sealed class X25519 : IKeyAgreement<X25519>
{
	private X25519Key _key;
	private bool _disposed;

	private X25519() { }

	/// <inheritdoc />
	public static int PrivateKeyLength => X25519Key.PrivateKeyLength;

	/// <inheritdoc />
	public static int PublicKeyLength => X25519Key.PublicKeyLength;

	/// <inheritdoc />
	public static int SharedSecretLength => X25519Key.SharedSecretLength;

	/// <inheritdoc />
	public bool HasPrivateKey
	{
		get
		{
			ObjectDisposedException.ThrowIf(_disposed, this);
			return _key.HasPrivateKey;
		}
	}

	/// <inheritdoc />
	public int SubjectPublicKeyInfoLength
	{
		get
		{
			ObjectDisposedException.ThrowIf(_disposed, this);
			return X25519Key.SubjectPublicKeyInfoLength;
		}
	}

	/// <inheritdoc />
	public int Pkcs8PrivateKeyLength
	{
		get
		{
			ObjectDisposedException.ThrowIf(_disposed, this);
			return _key.Pkcs8PrivateKeyLength;
		}
	}

	/// <inheritdoc />
	public static X25519 GenerateKey()
	{
		X25519 x25519 = new();
		x25519._key.GenerateKey();
		return x25519;
	}

	/// <inheritdoc />
	public static X25519 ImportPrivateKey(ReadOnlySpan<byte> source)
	{
		X25519 x25519 = new();
		x25519._key.ImportPrivateKey(source);
		return x25519;
	}

	/// <inheritdoc />
	public static X25519 ImportPublicKey(ReadOnlySpan<byte> source)
	{
		X25519 x25519 = new();
		x25519._key.ImportPublicKey(source);
		return x25519;
	}

	/// <inheritdoc />
	public static X25519 ImportSubjectPublicKeyInfo(ReadOnlySpan<byte> source)
	{
		X25519 x25519 = new();
		x25519._key.ImportSubjectPublicKeyInfo(source);
		return x25519;
	}

	/// <inheritdoc />
	public static X25519 ImportPkcs8PrivateKey(ReadOnlySpan<byte> source)
	{
		X25519 x25519 = new();
		x25519._key.ImportPkcs8PrivateKey(source);
		return x25519;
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
	public int ExportSubjectPublicKeyInfo(Span<byte> destination)
	{
		ObjectDisposedException.ThrowIf(_disposed, this);
		return _key.ExportSubjectPublicKeyInfo(destination);
	}

	/// <inheritdoc />
	public int ExportPkcs8PrivateKey(Span<byte> destination)
	{
		ObjectDisposedException.ThrowIf(_disposed, this);
		return _key.ExportPkcs8PrivateKey(destination);
	}

	/// <inheritdoc />
	public bool TryDeriveSharedSecret(ReadOnlySpan<byte> peerPublicKey, Span<byte> sharedSecret)
	{
		ObjectDisposedException.ThrowIf(_disposed, this);
		return _key.TryDeriveSharedSecret(peerPublicKey, sharedSecret);
	}

	/// <inheritdoc />
	public int DeriveSharedSecret(X25519 peer, Span<byte> sharedSecret)
	{
		ObjectDisposedException.ThrowIf(_disposed, this);
		ArgumentNullException.ThrowIfNull(peer);
		ObjectDisposedException.ThrowIf(peer._disposed, peer);
		_key.DeriveSharedSecret(in peer._key, sharedSecret);
		return SharedSecretLength;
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
