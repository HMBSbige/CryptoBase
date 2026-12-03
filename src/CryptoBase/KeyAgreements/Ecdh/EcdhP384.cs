using CryptoBase.EllipticCurves;

namespace CryptoBase.KeyAgreements.Ecdh;

/// <summary>
/// Provides elliptic curve Diffie–Hellman (ECDH) over the P-384 curve.
/// </summary>
/// <remarks>
/// <para>
/// The private key is big-endian and must lie in [1, n − 1].
/// A public key is in the uncompressed encoding, with both coordinates below the field prime, and lies on the curve:
/// <see cref="ImportPublicKey" /> throws for any other, and <see cref="TryDeriveSharedSecret" /> returns <see langword="false" /> for any other peer public key.
/// </para>
/// <para>
/// The shared secret is the x-coordinate of the shared point as big-endian bytes.
/// Exports and derivations may run concurrently on one instance.
/// </para>
/// <para>
/// SubjectPublicKeyInfo and PKCS #8 take id-ecPublicKey with the named curve (RFC 5480) and hold the public key uncompressed; other algorithm identifiers, parameters and point encodings are rejected.
/// A PKCS #8 export holds the ECPrivateKey (RFC 5915) with the private key, the curve and the public key.
/// A PKCS #8 import accepts an ECPrivateKey without the curve or the public key, but rejects either if it does not match the private key.
/// </para>
/// </remarks>
public sealed class EcdhP384 : IKeyAgreement<EcdhP384>
{
	private EcdhKey<P384Curve, P384CurveField, P384Order> _key;
	private bool _disposed;

	private EcdhP384() { }

	/// <inheritdoc />
	public static int PrivateKeyLength => EcdhKey<P384Curve, P384CurveField, P384Order>.PrivateKeyLength;

	/// <inheritdoc />
	public static int PublicKeyLength => EcdhKey<P384Curve, P384CurveField, P384Order>.PublicKeyLength;

	/// <inheritdoc />
	public static int SharedSecretLength => EcdhKey<P384Curve, P384CurveField, P384Order>.SharedSecretLength;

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
			return EcdhKey<P384Curve, P384CurveField, P384Order>.SubjectPublicKeyInfoLength;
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
	public static EcdhP384 GenerateKey()
	{
		EcdhP384 ecdh = new();
		ecdh._key.GenerateKey();
		return ecdh;
	}

	/// <inheritdoc />
	public static EcdhP384 ImportPrivateKey(ReadOnlySpan<byte> source)
	{
		EcdhP384 ecdh = new();
		ecdh._key.ImportPrivateKey(source);
		return ecdh;
	}

	/// <inheritdoc />
	public static EcdhP384 ImportPublicKey(ReadOnlySpan<byte> source)
	{
		EcdhP384 ecdh = new();
		ecdh._key.ImportPublicKey(source);
		return ecdh;
	}

	/// <inheritdoc />
	public static EcdhP384 ImportSubjectPublicKeyInfo(ReadOnlySpan<byte> source)
	{
		EcdhP384 ecdh = new();
		ecdh._key.ImportSubjectPublicKeyInfo(source);
		return ecdh;
	}

	/// <inheritdoc />
	public static EcdhP384 ImportPkcs8PrivateKey(ReadOnlySpan<byte> source)
	{
		EcdhP384 ecdh = new();
		ecdh._key.ImportPkcs8PrivateKey(source);
		return ecdh;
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
	public int DeriveSharedSecret(EcdhP384 peer, Span<byte> sharedSecret)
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
