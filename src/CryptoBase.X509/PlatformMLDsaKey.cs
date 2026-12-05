#if NET11_0_OR_GREATER
namespace CryptoBase.X509;

/// <summary>
/// Provides <see cref="ISignatureKey" /> over a platform <see cref="MLDsa" /> key, such as one in a key store, smart card or TPM whose private key cannot be exported.
/// </summary>
/// <remarks>
/// <para>
/// The key must hold the private key; the platform cannot report a missing private key, so <see cref="Sign" /> then throws <see cref="CryptographicException" />.
/// The instance supports the one algorithm of the key's parameter set, <see cref="SignatureAlgorithm.MLDsa44" />, <see cref="SignatureAlgorithm.MLDsa65" /> or <see cref="SignatureAlgorithm.MLDsa87" />:
/// pure ML-DSA with an empty context, as X.509 uses it (RFC 9881), which signs and verifies through the platform.
/// Verification uses a copy of the public key, so it does not reach the key store or device.
/// </para>
/// <para>
/// The private key is never exported: <see cref="Pkcs8PrivateKeyLength" /> and <see cref="ExportPkcs8PrivateKey" /> throw <see cref="InvalidOperationException" />.
/// Signing and verification may run concurrently on one instance; the instance passes one signing operation at a time to the platform, and likewise one verification.
/// </para>
/// </remarks>
public sealed class PlatformMLDsaKey : ISignatureKey
{
	private readonly MLDsa _key;
	private readonly MLDsa _publicKey;
	private readonly byte[] _subjectPublicKeyInfo;
	private readonly SignatureAlgorithm _algorithm;
	private readonly int _signatureLength;
	private readonly Lock _signLock = new();
	private readonly Lock _verifyLock = new();
	private bool _disposed;

	/// <summary>
	/// Initializes an instance over a platform key, and takes ownership of it.
	/// </summary>
	/// <remarks>Once the constructor returns, the instance disposes <paramref name="key" /> when it is disposed; if the constructor throws, the caller still owns <paramref name="key" />.</remarks>
	/// <param name="key">The platform key.</param>
	/// <exception cref="ArgumentNullException"><paramref name="key" /> is <see langword="null" />.</exception>
	/// <exception cref="ArgumentException">The SubjectPublicKeyInfo of <paramref name="key" /> is malformed, or is not ML-DSA-44, ML-DSA-65 or ML-DSA-87.</exception>
	/// <exception cref="CryptographicException">The platform fails to export the public key, or to import it as the copy that verifies.</exception>
	/// <exception cref="PlatformNotSupportedException">The platform does not support ML-DSA, so it cannot verify with a copy of the public key, as with a <paramref name="key" /> of another implementation.</exception>
	public PlatformMLDsaKey(MLDsa key)
	{
		ArgumentNullException.ThrowIfNull(key);

		byte[] subjectPublicKeyInfo = key.ExportSubjectPublicKeyInfo();

		_algorithm = SubjectPublicKeyInfo.Decode(subjectPublicKeyInfo, nameof(key)).KeyAlgorithm switch
		{
			PublicKeyAlgorithm.MLDsa44 => SignatureAlgorithm.MLDsa44,
			PublicKeyAlgorithm.MLDsa65 => SignatureAlgorithm.MLDsa65,
			PublicKeyAlgorithm.MLDsa87 => SignatureAlgorithm.MLDsa87,
			_ => throw new ArgumentException("The key is not ML-DSA-44, ML-DSA-65 or ML-DSA-87.", nameof(key))
		};
		_publicKey = MLDsa.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo);
		_signatureLength = _publicKey.Algorithm.SignatureSizeInBytes;
		_key = key;
		_subjectPublicKeyInfo = subjectPublicKeyInfo;
	}

	/// <summary>
	/// Gets <see langword="true" />: the instance is for a key that holds the private key.
	/// </summary>
	/// <exception cref="ObjectDisposedException">The instance has been disposed.</exception>
	public bool HasPrivateKey
	{
		get
		{
			ObjectDisposedException.ThrowIf(_disposed, this);
			return true;
		}
	}

	/// <inheritdoc />
	public int SubjectPublicKeyInfoLength
	{
		get
		{
			ObjectDisposedException.ThrowIf(_disposed, this);
			return _subjectPublicKeyInfo.Length;
		}
	}

	/// <summary>
	/// Throws <see cref="InvalidOperationException" />: the private key is not exportable.
	/// </summary>
	/// <exception cref="InvalidOperationException">Always, unless the instance has been disposed.</exception>
	/// <exception cref="ObjectDisposedException">The instance has been disposed.</exception>
	public int Pkcs8PrivateKeyLength
	{
		get
		{
			ObjectDisposedException.ThrowIf(_disposed, this);
			throw NotExportable();
		}
	}

	/// <inheritdoc />
	public bool Supports(SignatureAlgorithm algorithm)
	{
		ObjectDisposedException.ThrowIf(_disposed, this);
		return algorithm == _algorithm;
	}

	/// <inheritdoc />
	public int GetMaxSignatureLength(SignatureAlgorithm algorithm)
	{
		ObjectDisposedException.ThrowIf(_disposed, this);
		ThrowIfNotSupported(algorithm);
		return _signatureLength;
	}

	/// <inheritdoc />
	public int Sign(SignatureAlgorithm algorithm, ReadOnlySpan<byte> message, Span<byte> destination)
	{
		ObjectDisposedException.ThrowIf(_disposed, this);
		ThrowIfNotSupported(algorithm);
		ArgumentOutOfRangeException.ThrowIfLessThan(destination.Length, _signatureLength, nameof(destination));

		// The platform writes to a buffer of its own, so that destination stays unchanged if it fails.
		Span<byte> signature = stackalloc byte[_signatureLength];

		lock (_signLock)
		{
			ObjectDisposedException.ThrowIf(_disposed, this);
			_key.SignData(message, signature);
		}

		signature.CopyTo(destination);
		return _signatureLength;
	}

	/// <inheritdoc />
	public bool Verify(SignatureAlgorithm algorithm, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature)
	{
		ObjectDisposedException.ThrowIf(_disposed, this);
		ThrowIfNotSupported(algorithm);

		lock (_verifyLock)
		{
			ObjectDisposedException.ThrowIf(_disposed, this);
			return _publicKey.VerifyData(message, signature);
		}
	}

	/// <inheritdoc />
	public int ExportSubjectPublicKeyInfo(Span<byte> destination)
	{
		ObjectDisposedException.ThrowIf(_disposed, this);
		ArgumentOutOfRangeException.ThrowIfLessThan(destination.Length, _subjectPublicKeyInfo.Length, nameof(destination));

		_subjectPublicKeyInfo.CopyTo(destination);
		return _subjectPublicKeyInfo.Length;
	}

	/// <summary>
	/// Throws <see cref="InvalidOperationException" />: the private key is not exportable.
	/// </summary>
	/// <param name="destination">The output buffer, which remains unchanged.</param>
	/// <returns>Never returns.</returns>
	/// <exception cref="InvalidOperationException">Always, unless the instance has been disposed.</exception>
	/// <exception cref="ObjectDisposedException">The instance has been disposed.</exception>
	public int ExportPkcs8PrivateKey(Span<byte> destination)
	{
		ObjectDisposedException.ThrowIf(_disposed, this);
		throw NotExportable();
	}

	/// <summary>
	/// Disposes the instance and the platform key.
	/// </summary>
	public void Dispose()
	{
		// Neither key is disposed while an operation uses it.
		lock (_signLock)
		{
			lock (_verifyLock)
			{
				if (_disposed)
				{
					return;
				}

				_disposed = true;
			}
		}

		_key.Dispose();
		_publicKey.Dispose();
	}

	private void ThrowIfNotSupported(SignatureAlgorithm algorithm)
	{
		if (algorithm != _algorithm)
		{
			throw new ArgumentException("The key does not support the signature algorithm.", nameof(algorithm));
		}
	}

	private static InvalidOperationException NotExportable()
	{
		return new InvalidOperationException("The private key is not exportable.");
	}
}
#endif
