using CryptoBase.EllipticCurves;

namespace CryptoBase.KeyAgreements.Ecdh;

// As with ECKey, keep a key in one writable location and do not copy it.
internal struct EcdhKey<TCurve, TField, TOrder> : IDiffieHellmanKey<EcdhKey<TCurve, TField, TOrder>>
	where TCurve : struct, IECCurve
	where TField : unmanaged, IECField<TField>
	where TOrder : unmanaged, IMontgomeryModulus
{
	private ECKey<TCurve, TField, TOrder> _key;

	public static int PrivateKeyLength => ECKey<TCurve, TField, TOrder>.PrivateKeyLength;

	public static int PublicKeyLength => ECKey<TCurve, TField, TOrder>.PublicKeyLength;

	public static int SharedSecretLength => ECKey<TCurve, TField, TOrder>.SharedSecretLength;

	internal static int SubjectPublicKeyInfoLength => ECKey<TCurve, TField, TOrder>.SubjectPublicKeyInfoLength;

	internal readonly int Pkcs8PrivateKeyLength => _key.Pkcs8PrivateKeyLength;

	public static bool ClampsPrivateKey => false;

	public static byte PrivateKeyMask => ECKey<TCurve, TField, TOrder>.PrivateKeyMask;

	public readonly bool HasPrivateKey => _key.HasPrivateKey;

	public readonly bool HasPublicKey => _key.HasPublicKey;

	internal void GenerateKey()
	{
		_key.GenerateKey();
	}

	internal void ImportPrivateKey(ReadOnlySpan<byte> source)
	{
		_key.ImportPrivateKey(source);
	}

	internal void ImportPublicKey(ReadOnlySpan<byte> source)
	{
		_key.ImportPublicKey(source);
	}

	internal void ImportSubjectPublicKeyInfo(ReadOnlySpan<byte> source)
	{
		_key.ImportSubjectPublicKeyInfo(source);
	}

	internal void ImportPkcs8PrivateKey(ReadOnlySpan<byte> source)
	{
		_key.ImportPkcs8PrivateKey(source);
	}

	public bool TryImportPrivateKey(ReadOnlySpan<byte> source)
	{
		return _key.TryImportPrivateKey(source);
	}

	// The cofactor is 1 and a private key lies in [1, n − 1], so its product with any point on the curve is not the point at infinity.
	public bool TryImportPublicKey(ReadOnlySpan<byte> source)
	{
		return _key.TryImportPublicKey(source);
	}

	public readonly int ExportPrivateKey(Span<byte> destination)
	{
		return _key.ExportPrivateKey(destination);
	}

	public readonly int ExportPublicKey(Span<byte> destination)
	{
		return _key.ExportPublicKey(destination);
	}

	internal readonly int ExportSubjectPublicKeyInfo(Span<byte> destination)
	{
		return _key.ExportSubjectPublicKeyInfo(destination);
	}

	internal readonly int ExportPkcs8PrivateKey(Span<byte> destination)
	{
		return _key.ExportPkcs8PrivateKey(destination);
	}

	public readonly bool TryDeriveSharedSecret(ReadOnlySpan<byte> peerPublicKey, Span<byte> sharedSecret)
	{
		return _key.TryDeriveSharedSecret(peerPublicKey, sharedSecret);
	}

	// With the stored public point of peer, which an import checked, so the derivation does not fail.
	internal readonly void DeriveSharedSecret(in EcdhKey<TCurve, TField, TOrder> peer, Span<byte> sharedSecret)
	{
		if (!HasPrivateKey)
		{
			ThrowHelper.ThrowMissingKey("private key");
		}

		ArgumentOutOfRangeException.ThrowIfLessThan(sharedSecret.Length, SharedSecretLength, nameof(sharedSecret));

		bool derived = ECGroup<TCurve, TField, TOrder>.TryMultiplyExportX(in peer._key.PublicPoint, in _key.PrivateScalar, sharedSecret.Slice(0, SharedSecretLength));
		Debug.Assert(derived);
	}

	public static void DeriveSharedSecret(in EcdhKey<TCurve, TField, TOrder> privateKey, in EcdhKey<TCurve, TField, TOrder> publicKey, Span<byte> destination)
	{
		privateKey.DeriveSharedSecret(in publicKey, destination);
	}

	// GeneratePrivateScalar draws before anything is written.
	public static void GenerateEphemeral(in EcdhKey<TCurve, TField, TOrder> publicKey, Span<byte> ephemeralPublicKey, Span<byte> sharedSecret)
	{
		FieldElement<TOrder> ephemeral = default;

		try
		{
			ECKey<TCurve, TField, TOrder>.GeneratePrivateScalar(SystemRandom.Fill, out ephemeral);
			ECGroup<TCurve, TField, TOrder>.MultiplyEncodeExportX(in publicKey._key.PublicPoint, in ephemeral, ephemeralPublicKey.Slice(0, PublicKeyLength), sharedSecret.Slice(0, SharedSecretLength));
		}
		finally
		{
			ephemeral.ZeroMemory();
		}
	}

	public void Clear()
	{
		_key.Clear();
	}
}
