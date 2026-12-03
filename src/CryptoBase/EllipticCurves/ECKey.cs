using System.Diagnostics.CodeAnalysis;

namespace CryptoBase.EllipticCurves;

// The private key d is a plain value in [1, n − 1].
// Keep a key in one writable location and do not copy it: a copy keeps d where Clear cannot reach it.
internal struct ECKey<TCurve, TField, TOrder>
	where TCurve : struct, IECCurve
	where TField : unmanaged, IECField<TField>
	where TOrder : unmanaged, IMontgomeryModulus
{
	private FieldElement<TOrder> _privateKey;
	private AffinePoint<TField> _publicKey;

	internal static int PrivateKeyLength => TOrder.ByteLength;

	internal static int PublicKeyLength => ECGroup<TCurve, TField, TOrder>.EncodedLength;

	internal static int SharedSecretLength => TField.ByteLength;

	// Clears the bits above the bit length of n.
	internal static byte PrivateKeyMask => (byte)(0xFF >> 8 * TOrder.ByteLength - TOrder.BitLength);

	internal static int SubjectPublicKeyInfoLength => KeyInfoDer.GetSubjectPublicKeyInfoLength(TCurve.AlgorithmIdentifier, PublicKeyLength);

	private static ReadOnlySpan<byte> NamedCurve => IECCurve.NamedCurveOf<TCurve>();

	// The BIT STRING, with no unused bits, of the public key.
	private static int PublicKeyBitStringLength => KeyInfoDer.GetEncodedLength(1 + PublicKeyLength);

	// The contents of the ECPrivateKey of RFC 5915: version 1, the private key, the curve and the public key.
	private static int ECPrivateKeyContentLength => 3 + KeyInfoDer.GetEncodedLength(PrivateKeyLength) + KeyInfoDer.GetEncodedLength(NamedCurve.Length) + KeyInfoDer.GetEncodedLength(PublicKeyBitStringLength);

	// An export holds the curve and the public key, so the length is fixed.
	private static int EncodedPkcs8Length => KeyInfoDer.GetPrivateKeyInfoLength(TCurve.AlgorithmIdentifier, ECPrivateKeyContentLength);

	internal readonly int Pkcs8PrivateKeyLength
	{
		get
		{
			if (!HasPrivateKey)
			{
				ThrowHelper.ThrowMissingKey("private key");
			}

			return EncodedPkcs8Length;
		}
	}

	internal bool HasPrivateKey { readonly get; private set; }

	// Set whenever HasPrivateKey is.
	internal bool HasPublicKey { readonly get; private set; }

	[UnscopedRef]
	internal readonly ref readonly FieldElement<TOrder> PrivateScalar
	{
		get
		{
			Debug.Assert(HasPrivateKey);

			return ref _privateKey;
		}
	}

	[UnscopedRef]
	internal readonly ref readonly AffinePoint<TField> PublicPoint
	{
		get
		{
			Debug.Assert(HasPublicKey);

			return ref _publicKey;
		}
	}

	internal void GenerateKey()
	{
		GenerateKey(SystemRandom.Fill);
	}

	// If fill throws, the key stays as it was.
	internal void GenerateKey(Action<Span<byte>> fill)
	{
		Unsafe.SkipInit(out FieldElement<TOrder> privateKey);

		try
		{
			GeneratePrivateScalar(fill, out privateKey);
			SetKey(in privateKey);
		}
		finally
		{
			privateKey.ZeroMemory();
		}
	}

	// Sets result to a d in [1, n − 1] drawn from fill.
	// Only the retry after a candidate outside that range branches.
	internal static void GeneratePrivateScalar(Action<Span<byte>> fill, out FieldElement<TOrder> result)
	{
		using CryptoBuffer<byte> buffer = new(stackalloc byte[PrivateKeyLength]);
		Span<byte> candidate = buffer.Span;

		do
		{
			fill(candidate);
			candidate[0] &= PrivateKeyMask;
		}
		while (!FieldElement<TOrder>.TryImportNonzero(candidate, out result));
	}

	internal bool TryImportPrivateKey(ReadOnlySpan<byte> source)
	{
		bool imported = FieldElement<TOrder>.TryImportNonzero(source, out FieldElement<TOrder> privateKey);

		if (imported)
		{
			SetKey(in privateKey);
		}
		else
		{
			Clear();
		}

		privateKey.ZeroMemory();
		return imported;
	}

	internal bool TryImportPublicKey(ReadOnlySpan<byte> source)
	{
		Clear();

		if (!ECGroup<TCurve, TField, TOrder>.TryDecode(source, out _publicKey))
		{
			return false;
		}

		HasPublicKey = true;
		return true;
	}

	// The imports below throw ArgumentException for source, with the key cleared, for an invalid key or encoding; a raw key of the wrong length throws before the key changes.
	internal void ImportPrivateKey(ReadOnlySpan<byte> source)
	{
		ArgumentOutOfRangeException.ThrowIfNotEqual(source.Length, PrivateKeyLength, nameof(source));

		if (!TryImportPrivateKey(source))
		{
			ThrowHelper.ThrowInvalidKey(nameof(source));
		}
	}

	internal void ImportPublicKey(ReadOnlySpan<byte> source)
	{
		ArgumentOutOfRangeException.ThrowIfNotEqual(source.Length, PublicKeyLength, nameof(source));

		if (!TryImportPublicKey(source))
		{
			ThrowHelper.ThrowInvalidKey(nameof(source));
		}
	}

	// A SubjectPublicKeyInfo of id-ecPublicKey with the named curve of TCurve.
	internal void ImportSubjectPublicKeyInfo(ReadOnlySpan<byte> source)
	{
		if (!KeyInfoDer.TryReadSubjectPublicKeyInfo(TCurve.AlgorithmIdentifier, source, out ReadOnlySpan<byte> publicKey) || !TryImportPublicKey(publicKey))
		{
			Clear();
			ThrowHelper.ThrowInvalidKey(nameof(source));
		}
	}

	// A PrivateKeyInfo or OneAsymmetricKey (RFC 5958) of id-ecPublicKey with the named curve of TCurve, holding an ECPrivateKey; a public key in the outer structure is optional but must match.
	internal void ImportPkcs8PrivateKey(ReadOnlySpan<byte> source)
	{
		if (!KeyInfoDer.TryReadPrivateKeyInfo(TCurve.AlgorithmIdentifier, source, out ReadOnlySpan<byte> privateKey, out ReadOnlySpan<byte> publicKey)
			|| !TryImportECPrivateKey(privateKey)
			|| !publicKey.IsEmpty && !MatchesPublicKey(publicKey))
		{
			Clear();
			ThrowHelper.ThrowInvalidKey(nameof(source));
		}
	}

	// An ECPrivateKey (RFC 5915, Sec. 3) alone.
	internal void ImportECPrivateKey(ReadOnlySpan<byte> source)
	{
		if (!TryImportECPrivateKey(source))
		{
			Clear();
			ThrowHelper.ThrowInvalidKey(nameof(source));
		}
	}

	internal readonly int ExportPrivateKey(Span<byte> destination)
	{
		if (!HasPrivateKey)
		{
			ThrowHelper.ThrowMissingKey("private key");
		}

		ArgumentOutOfRangeException.ThrowIfLessThan(destination.Length, PrivateKeyLength, nameof(destination));

		FieldElement<TOrder>.Export(in _privateKey, destination.Slice(0, PrivateKeyLength));
		return PrivateKeyLength;
	}

	internal readonly int ExportPublicKey(Span<byte> destination)
	{
		if (!HasPublicKey)
		{
			ThrowHelper.ThrowMissingKey("public key");
		}

		ArgumentOutOfRangeException.ThrowIfLessThan(destination.Length, PublicKeyLength, nameof(destination));

		ECGroup<TCurve, TField, TOrder>.Encode(in _publicKey, destination.Slice(0, PublicKeyLength));
		return PublicKeyLength;
	}

	internal readonly int ExportSubjectPublicKeyInfo(Span<byte> destination)
	{
		if (!HasPublicKey)
		{
			ThrowHelper.ThrowMissingKey("public key");
		}

		int offset = KeyInfoDer.WriteSubjectPublicKeyInfoHeader(TCurve.AlgorithmIdentifier, PublicKeyLength, destination);
		ECGroup<TCurve, TField, TOrder>.Encode(in _publicKey, destination.Slice(offset, PublicKeyLength));
		return SubjectPublicKeyInfoLength;
	}

	// ECPrivateKey { 1, OCTET STRING d, [0] curve, [1] BIT STRING Q }, written in place so that no other buffer holds d.
	internal readonly int ExportPkcs8PrivateKey(Span<byte> destination)
	{
		if (!HasPrivateKey)
		{
			ThrowHelper.ThrowMissingKey("private key");
		}

		int offset = KeyInfoDer.WritePrivateKeyInfoHeader(TCurve.AlgorithmIdentifier, KeyInfoDer.SequenceTag, ECPrivateKeyContentLength, destination);
		offset += KeyInfoDer.Write([0x02, 0x01, 0x01], destination.Slice(offset));
		offset += KeyInfoDer.WriteHeader(KeyInfoDer.OctetStringTag, PrivateKeyLength, destination.Slice(offset));
		FieldElement<TOrder>.Export(in _privateKey, destination.Slice(offset, PrivateKeyLength));
		offset += PrivateKeyLength;
		offset += KeyInfoDer.WriteHeader(0xA0, NamedCurve.Length, destination.Slice(offset));
		offset += KeyInfoDer.Write(NamedCurve, destination.Slice(offset));
		offset += KeyInfoDer.WriteHeader(0xA1, PublicKeyBitStringLength, destination.Slice(offset));
		offset += KeyInfoDer.WriteHeader(KeyInfoDer.BitStringTag, 1 + PublicKeyLength, destination.Slice(offset));
		destination[offset++] = 0;
		ECGroup<TCurve, TField, TOrder>.Encode(in _publicKey, destination.Slice(offset, PublicKeyLength));
		offset += PublicKeyLength;
		Debug.Assert(offset == EncodedPkcs8Length);
		return offset;
	}

	internal readonly bool TryDeriveSharedSecret(ReadOnlySpan<byte> peerPublicKey, Span<byte> sharedSecret)
	{
		if (!HasPrivateKey)
		{
			ThrowHelper.ThrowMissingKey("private key");
		}

		ArgumentOutOfRangeException.ThrowIfLessThan(sharedSecret.Length, SharedSecretLength, nameof(sharedSecret));

		if (!ECGroup<TCurve, TField, TOrder>.TryDecode(peerPublicKey, out AffinePoint<TField> peer))
		{
			return false;
		}

		return ECGroup<TCurve, TField, TOrder>.TryMultiplyExportX(in peer, in _privateKey, sharedSecret.Slice(0, SharedSecretLength));
	}

	internal void Clear()
	{
		_privateKey.ZeroMemory();
		_publicKey.ZeroMemory();
		HasPrivateKey = false;
		HasPublicKey = false;
	}

	// The curve and the public key are optional but must match.
	private bool TryImportECPrivateKey(ReadOnlySpan<byte> source)
	{
		return ECPrivateKeyDer.TryRead(source, out ReadOnlySpan<byte> privateKey, out ReadOnlySpan<byte> parameters, out ReadOnlySpan<byte> publicKey)
			&& privateKey.Length == PrivateKeyLength
			&& (parameters.IsEmpty || parameters.SequenceEqual(NamedCurve))
			&& TryImportPrivateKey(privateKey)
			&& (publicKey.IsEmpty || MatchesPublicKey(publicKey));
	}

	private readonly bool MatchesPublicKey(ReadOnlySpan<byte> publicKey)
	{
		Span<byte> encoding = stackalloc byte[PublicKeyLength];
		ExportPublicKey(encoding);
		return publicKey.SequenceEqual(encoding);
	}

	private void SetKey(in FieldElement<TOrder> privateKey)
	{
		ECGroup<TCurve, TField, TOrder>.MultiplyBaseToAffine(in privateKey, out AffinePoint<TField> publicKey);
		_privateKey = privateKey;
		_publicKey = publicKey;
		HasPrivateKey = true;
		HasPublicKey = true;
	}
}
