namespace CryptoBase.KeyAgreements.Xdh;

/// <summary>
/// Provides the X448 Diffie–Hellman function over Curve448 (RFC 7748).
/// </summary>
/// <remarks>
/// <para>
/// Every 56-byte value except the eight that clamp to 4L is a valid private key; <see cref="ImportPrivateKey" /> and <see cref="ImportPkcs8PrivateKey" /> throw for those, whose public key would be 0.
/// A private key is clamped when used, and <see cref="ExportPrivateKey" /> writes back the bytes that were imported; <see cref="GenerateKey" /> gives a clamped one, as RFC 8410, Appendix A, expects of a PKCS #8 encoding.
/// The public key and the shared secret are 56-byte little-endian u-coordinates.
/// </para>
/// <para>
/// A public key of 56 bytes is accepted in any encoding: all its bits count, and a u-coordinate of the field prime or more is reduced, as RFC 7748 requires; an imported one is kept as given, and <see cref="ExportPublicKey" /> writes it back.
/// <see cref="ImportPublicKey" /> and <see cref="ImportSubjectPublicKeyInfo" /> throw only for a point of small order, whose u-coordinate reduces to 0 or ±1 and which gives an all-zero shared secret with every private key.
/// <see cref="TryDeriveSharedSecret" /> returns <see langword="false" /> if the peer public key has the wrong length or the shared secret is all zeros.
/// Exports and derivations may run concurrently on one instance.
/// </para>
/// <para>
/// The DER encodings are those of RFC 8410, with the parameters of the algorithm identifier absent.
/// A PKCS #8 export holds the private key alone in a version 1 PrivateKeyInfo.
/// A PKCS #8 import rejects a public key other than the canonical one that the private key gives.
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
			return X448Key.SubjectPublicKeyInfoLength;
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
	public static X448 ImportPublicKey(ReadOnlySpan<byte> source)
	{
		X448 x448 = new();
		x448._key.ImportPublicKey(source);
		return x448;
	}

	/// <inheritdoc />
	public static X448 ImportSubjectPublicKeyInfo(ReadOnlySpan<byte> source)
	{
		X448 x448 = new();
		x448._key.ImportSubjectPublicKeyInfo(source);
		return x448;
	}

	/// <inheritdoc />
	public static X448 ImportPkcs8PrivateKey(ReadOnlySpan<byte> source)
	{
		X448 x448 = new();
		x448._key.ImportPkcs8PrivateKey(source);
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
	public int DeriveSharedSecret(X448 peer, Span<byte> sharedSecret)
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
