using CryptoBase.Abstractions;

namespace CryptoBase.Kems.MLKem;

/// <summary>
/// Provides ML-KEM-768, the module-lattice-based key-encapsulation mechanism of FIPS 203 with the parameter set for security category 3.
/// </summary>
/// <remarks>
/// <para>
/// Importing an encapsulation key performs the modulus check of FIPS 203, Section 7.2.
/// Importing a decapsulation key performs the checks of Section 7.3, the modulus check on both the embedded encapsulation key and the secret vector, and the pairwise consistency test of Section 7.1 with a random message.
/// </para>
/// <para>
/// <see cref="TryDecapsulate" /> returns <see langword="false" /> only for a ciphertext of the wrong length; any other ciphertext that was not encapsulated to the key is rejected implicitly.
/// </para>
/// <para>
/// The private seed is d ‖ z, and every 64-byte value is valid.
/// The key is expanded once, when it is generated or imported.
/// Encapsulation and decapsulation may run concurrently on one instance.
/// </para>
/// <para>
/// The DER encodings are those of RFC 9935, and <see cref="ImportSubjectPublicKeyInfo" /> checks the encapsulation key as <see cref="ImportEncapsulationKey" /> checks it.
/// A PKCS #8 export holds the seed form if the instance holds the private seed and the expandedKey form otherwise;
/// an import accepts the seed, expandedKey and both forms, keeps the seed if there is one, checks an expandedKey as <see cref="ImportDecapsulationKey" /> checks it,
/// and rejects a seed that does not expand to the expandedKey beside it, or a public key other than the encapsulation key.
/// </para>
/// </remarks>
public sealed class MLKem768 : IKem<MLKem768>, IDerKey<MLKem768>
{
	private MLKemKey<MLKem768Parameters> _key;
	private bool _disposed;

	private MLKem768() { }

	/// <inheritdoc />
	public static int EncapsulationKeyLength => MLKemKey<MLKem768Parameters>.EncapsulationKeyLength;

	/// <inheritdoc />
	public static int DecapsulationKeyLength => MLKemKey<MLKem768Parameters>.DecapsulationKeyLength;

	/// <inheritdoc />
	public static int PrivateSeedLength => MLKemKey<MLKem768Parameters>.PrivateSeedLength;

	/// <inheritdoc />
	public static int CiphertextLength => MLKemKey<MLKem768Parameters>.CiphertextLength;

	/// <inheritdoc />
	public static int SharedSecretLength => MLKemKey<MLKem768Parameters>.SharedSecretLength;

	/// <inheritdoc />
	public bool HasPrivateSeed
	{
		get
		{
			ObjectDisposedException.ThrowIf(_disposed, this);
			return _key.HasPrivateSeed;
		}
	}

	/// <inheritdoc />
	public bool HasDecapsulationKey
	{
		get
		{
			ObjectDisposedException.ThrowIf(_disposed, this);
			return _key.HasDecapsulationKey;
		}
	}

	/// <inheritdoc />
	bool IDerKey.HasPrivateKey => HasDecapsulationKey;

	/// <inheritdoc />
	public int SubjectPublicKeyInfoLength
	{
		get
		{
			ObjectDisposedException.ThrowIf(_disposed, this);
			return MLKemKey<MLKem768Parameters>.SubjectPublicKeyInfoLength;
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
	public static MLKem768 GenerateKey()
	{
		MLKem768 kem = new();
		kem._key.GenerateKey();
		return kem;
	}

	/// <inheritdoc />
	public static MLKem768 ImportPrivateSeed(ReadOnlySpan<byte> source)
	{
		MLKem768 kem = new();
		kem._key.ImportPrivateSeed(source);
		return kem;
	}

	/// <inheritdoc />
	public static MLKem768 ImportDecapsulationKey(ReadOnlySpan<byte> source)
	{
		MLKem768 kem = new();
		kem._key.ImportDecapsulationKey(source);
		return kem;
	}

	/// <inheritdoc />
	public static MLKem768 ImportEncapsulationKey(ReadOnlySpan<byte> source)
	{
		MLKem768 kem = new();
		kem._key.ImportEncapsulationKey(source);
		return kem;
	}

	/// <inheritdoc />
	public static MLKem768 ImportSubjectPublicKeyInfo(ReadOnlySpan<byte> source)
	{
		MLKem768 kem = new();
		kem._key.ImportSubjectPublicKeyInfo(source);
		return kem;
	}

	/// <inheritdoc />
	public static MLKem768 ImportPkcs8PrivateKey(ReadOnlySpan<byte> source)
	{
		MLKem768 kem = new();
		kem._key.ImportPkcs8PrivateKey(source);
		return kem;
	}

	/// <inheritdoc />
	public int ExportPrivateSeed(Span<byte> destination)
	{
		ObjectDisposedException.ThrowIf(_disposed, this);
		return _key.ExportPrivateSeed(destination);
	}

	/// <inheritdoc />
	public int ExportDecapsulationKey(Span<byte> destination)
	{
		ObjectDisposedException.ThrowIf(_disposed, this);
		return _key.ExportDecapsulationKey(destination);
	}

	/// <inheritdoc />
	public int ExportEncapsulationKey(Span<byte> destination)
	{
		ObjectDisposedException.ThrowIf(_disposed, this);
		return _key.ExportEncapsulationKey(destination);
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
	public void Encapsulate(Span<byte> ciphertext, Span<byte> sharedSecret)
	{
		ObjectDisposedException.ThrowIf(_disposed, this);
		_key.Encapsulate(ciphertext, sharedSecret);
	}

	// ML-KEM.Encaps_internal with a given m, for known-answer tests.
	internal void Encapsulate(ReadOnlySpan<byte> message, Span<byte> ciphertext, Span<byte> sharedSecret)
	{
		ObjectDisposedException.ThrowIf(_disposed, this);
		_key.Encapsulate(message, ciphertext, sharedSecret);
	}

	/// <inheritdoc />
	public bool TryDecapsulate(ReadOnlySpan<byte> ciphertext, Span<byte> sharedSecret)
	{
		ObjectDisposedException.ThrowIf(_disposed, this);
		return _key.TryDecapsulate(ciphertext, sharedSecret);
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
