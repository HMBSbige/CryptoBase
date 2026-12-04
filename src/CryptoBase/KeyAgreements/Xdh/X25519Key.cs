using CryptoBase.EllipticCurves.Curve25519;
using System.Diagnostics.CodeAnalysis;

namespace CryptoBase.KeyAgreements.Xdh;

// The private key is any 32 bytes, kept as imported and clamped where it is used.
// The public key is a u-coordinate: canonical where the key derives it, the bytes as given where it was imported alone.
// Keep a key in one writable location and do not copy it: a copy keeps the private key where Clear cannot reach it.
internal struct X25519Key : IDiffieHellmanKey<X25519Key>
{
	internal const int PrivateKeyLength = 32;
	internal const int PublicKeyLength = 32;
	internal const int SharedSecretLength = 32;

	private InlineArray32<byte> _privateKey;
	private InlineArray32<byte> _publicKey;

	// id-X25519 (RFC 8410 §3), whose parameters are absent.
	private static ReadOnlySpan<byte> AlgorithmIdentifier => [0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x6E];

	internal static int SubjectPublicKeyInfoLength => KeyInfoDer.GetSubjectPublicKeyInfoLength(AlgorithmIdentifier, PublicKeyLength);

	internal readonly int Pkcs8PrivateKeyLength
	{
		get
		{
			if (!HasPrivateKey)
			{
				ThrowHelper.ThrowMissingKey("private key");
			}

			return KeyInfoDer.GetPrivateKeyInfoLength(AlgorithmIdentifier, PrivateKeyLength);
		}
	}

	public bool HasPrivateKey { readonly get; private set; }

	// Set whenever HasPrivateKey is.
	public bool HasPublicKey { readonly get; private set; }

	[UnscopedRef]
	internal readonly ReadOnlySpan<byte> PublicKey
	{
		get
		{
			Debug.Assert(HasPublicKey);

			return _publicKey;
		}
	}

	// If drawing the key throws, the key stays as it was.
	// Clamped, as RFC 8410, Appendix A, counts an unclamped private key among incorrect keys; imported keys are kept as they are.
	internal void GenerateKey()
	{
		using CryptoBuffer<byte> privateKey = new(stackalloc byte[PrivateKeyLength]);
		SystemRandom.Fill(privateKey.Span);
		Clamp(privateKey.Span, privateKey.Span);
		SetKey(privateKey.Span);
	}

	internal void ImportPrivateKey(ReadOnlySpan<byte> source)
	{
		ArgumentOutOfRangeException.ThrowIfNotEqual(source.Length, PrivateKeyLength, nameof(source));

		SetKey(source);
	}

	internal void ImportPublicKey(ReadOnlySpan<byte> source)
	{
		ArgumentOutOfRangeException.ThrowIfNotEqual(source.Length, PublicKeyLength, nameof(source));

		if (!TryImportPublicKey(source))
		{
			ThrowHelper.ThrowInvalidKey(nameof(source));
		}
	}

	internal void ImportSubjectPublicKeyInfo(ReadOnlySpan<byte> source)
	{
		if (!KeyInfoDer.TryReadSubjectPublicKeyInfo(AlgorithmIdentifier, source, out ReadOnlySpan<byte> publicKey) || !TryImportPublicKey(publicKey))
		{
			ThrowHelper.ThrowInvalidKey(nameof(source));
		}
	}

	// A publicKey of OneAsymmetricKey must be the one that the private key gives, byte for byte.
	internal void ImportPkcs8PrivateKey(ReadOnlySpan<byte> source)
	{
		if (KeyInfoDer.TryReadCurvePrivateKeyInfo(AlgorithmIdentifier, source, PrivateKeyLength, out ReadOnlySpan<byte> key, out ReadOnlySpan<byte> publicKey))
		{
			SetKey(key);

			if (publicKey.IsEmpty || publicKey.SequenceEqual(PublicKey))
			{
				return;
			}
		}

		Clear();
		ThrowHelper.ThrowInvalidKey(nameof(source));
	}

	// Every 32-byte string is a private key: false, with the key cleared, for the wrong length alone.
	public bool TryImportPrivateKey(ReadOnlySpan<byte> source)
	{
		if (source.Length is not PrivateKeyLength)
		{
			Clear();
			return false;
		}

		SetKey(source);
		return true;
	}

	// For a key without the private key, as an encapsulation key or a public key imported alone is: false, with the key cleared, for the wrong length or a point whose shared secret is all zeros with every private key.
	public bool TryImportPublicKey(ReadOnlySpan<byte> source)
	{
		Clear();

		if (source.Length is not PublicKeyLength || IsSmallOrder(source))
		{
			return false;
		}

		source.CopyTo(_publicKey);
		HasPublicKey = true;
		return true;
	}

	// As stored, without clamping, as draft-ietf-hpke-hpke serializes it; RFC 9180, Sec. 7.1.2 and its erratum 7121 clamp it instead, which gives the same key.
	public readonly int ExportPrivateKey(Span<byte> destination)
	{
		if (!HasPrivateKey)
		{
			ThrowHelper.ThrowMissingKey("private key");
		}

		ArgumentOutOfRangeException.ThrowIfLessThan(destination.Length, PrivateKeyLength, nameof(destination));

		((ReadOnlySpan<byte>)_privateKey).CopyTo(destination);
		return PrivateKeyLength;
	}

	public readonly int ExportPublicKey(Span<byte> destination)
	{
		if (!HasPublicKey)
		{
			ThrowHelper.ThrowMissingKey("public key");
		}

		ArgumentOutOfRangeException.ThrowIfLessThan(destination.Length, PublicKeyLength, nameof(destination));

		((ReadOnlySpan<byte>)_publicKey).CopyTo(destination);
		return PublicKeyLength;
	}

	internal readonly int ExportSubjectPublicKeyInfo(Span<byte> destination)
	{
		if (!HasPublicKey)
		{
			ThrowHelper.ThrowMissingKey("public key");
		}

		return KeyInfoDer.WriteSubjectPublicKeyInfo(AlgorithmIdentifier, PublicKey, destination);
	}

	// Version 1, without the public key, which RFC 8410 §7 leaves optional.
	internal readonly int ExportPkcs8PrivateKey(Span<byte> destination)
	{
		if (!HasPrivateKey)
		{
			ThrowHelper.ThrowMissingKey("private key");
		}

		return KeyInfoDer.WritePrivateKeyInfo(AlgorithmIdentifier, KeyInfoDer.OctetStringTag, _privateKey, destination);
	}

	public readonly bool TryDeriveSharedSecret(ReadOnlySpan<byte> peerPublicKey, Span<byte> sharedSecret)
	{
		if (!HasPrivateKey)
		{
			ThrowHelper.ThrowMissingKey("private key");
		}

		ArgumentOutOfRangeException.ThrowIfLessThan(sharedSecret.Length, SharedSecretLength, nameof(sharedSecret));

		return TryDeriveSharedSecret(_privateKey, peerPublicKey, sharedSecret);
	}

	// With the stored public key of peer, which an import checked, so the derivation does not fail.
	internal readonly void DeriveSharedSecret(in X25519Key peer, Span<byte> sharedSecret)
	{
		Debug.Assert(peer.HasPublicKey);

		if (!HasPrivateKey)
		{
			ThrowHelper.ThrowMissingKey("private key");
		}

		ArgumentOutOfRangeException.ThrowIfLessThan(sharedSecret.Length, SharedSecretLength, nameof(sharedSecret));

		bool derived = TryDeriveSharedSecret(_privateKey, peer._publicKey, sharedSecret.Slice(0, SharedSecretLength));
		Debug.Assert(derived);
	}

	public void Clear()
	{
		_privateKey.ZeroMemory();
		_publicKey.ZeroMemory();
		HasPrivateKey = false;
		HasPublicKey = false;
	}

	// decodeScalar25519 of RFC 7748 §5.
	internal static void Clamp(ReadOnlySpan<byte> privateKey, Span<byte> destination)
	{
		Debug.Assert(privateKey.Length is PrivateKeyLength && destination.Length is PrivateKeyLength);

		privateKey.CopyTo(destination);
		destination[0] &= 0xF8;
		destination[PrivateKeyLength - 1] = (byte)(destination[PrivateKeyLength - 1] & 0x7F | 0x40);
	}

	// X25519(k, 9) by the fixed-base multiplication on the Edwards curve and the birational map, as B maps to u = 9.
	// The product is never the identity, which would map to 0, as a clamped k is not a multiple of L.
	internal static void DerivePublicKey(ReadOnlySpan<byte> privateKey, Span<byte> publicKey)
	{
		Debug.Assert(publicKey.Length is PublicKeyLength);

		using CryptoBuffer<byte> scalar = new(stackalloc byte[PrivateKeyLength]);
		Clamp(privateKey, scalar.Span);
		Edwards25519.MultiplyBase(scalar.Span, out EdwardsPoint point);
		Edwards25519.ToMontgomeryU(in point, publicKey);
		point.ZeroMemory();
	}

	// X25519(k, u) into sharedSecret, unless the result is all zeros: then false, with sharedSecret unchanged.
	// A clamped k is a multiple of 8 but not of the order of a larger subgroup of the curve or its twist, so the result is zero just for a point whose order divides 8 and the return value depends on peerPublicKey alone.
	// The peer key is read in full before sharedSecret is written, so the two may overlap.
	internal static bool TryDeriveSharedSecret(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> peerPublicKey, Span<byte> sharedSecret)
	{
		Debug.Assert(privateKey.Length is PrivateKeyLength && sharedSecret.Length >= SharedSecretLength);

		if (peerPublicKey.Length is not PublicKeyLength)
		{
			return false;
		}

		using CryptoBuffer<byte> scalar = new(stackalloc byte[PrivateKeyLength]);
		using CryptoBuffer<byte> secret = new(stackalloc byte[SharedSecretLength]);
		Clamp(privateKey, scalar.Span);
		Field25519.FromBytes(peerPublicKey, out Field25519 u);
		Curve25519KernelDispatch.Ladder(scalar.Span, in u, out Field25519 x, out Field25519 z);
		Field25519.Invert(in z, out z);
		Field25519.Multiply(in x, in z, out x);
		Field25519.ToBytes(in x, secret.Span);
		x.ZeroMemory();
		z.ZeroMemory();

		if (FixedTime.Accumulate(secret.Span) is 0)
		{
			return false;
		}

		secret.Span.CopyTo(sharedSecret);
		return true;
	}

	// X25519(k, 9) into publicKey and X25519(k, u) into sharedSecret, for a peer key that is not of small order, as an encapsulation key is not, with one inversion for both: 1/((Z − Y)·z) gives 1/(Z − Y) for the map of the fixed-base product and 1/z for the ladder.
	// Neither factor is 0, as a clamped k is not a multiple of L or of the order of the peer point, so neither result fails.
	internal static void DerivePublicKeyAndSharedSecret(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> peerPublicKey, Span<byte> publicKey, Span<byte> sharedSecret)
	{
		Debug.Assert(peerPublicKey.Length is PublicKeyLength && publicKey.Length is PublicKeyLength && sharedSecret.Length is SharedSecretLength);

		using CryptoBuffer<byte> scalar = new(stackalloc byte[PrivateKeyLength]);
		Clamp(privateKey, scalar.Span);
		Edwards25519.MultiplyBase(scalar.Span, out EdwardsPoint point);
		Field25519.FromBytes(peerPublicKey, out Field25519 u);
		Curve25519KernelDispatch.Ladder(scalar.Span, in u, out Field25519 x, out Field25519 z);
		Field25519.Add(in point.Z, in point.Y, out Field25519 numerator);
		Field25519.Subtract(in point.Z, in point.Y, out Field25519 denominator);
		Field25519.Multiply(in denominator, in z, out Field25519 inverse);
		Field25519.Invert(in inverse, out inverse);
		Field25519.Multiply(in inverse, in z, out z);
		Field25519.Multiply(in inverse, in denominator, out inverse);
		Field25519.Multiply(in numerator, in z, out numerator);
		Field25519.ToBytes(in numerator, publicKey);
		Field25519.Multiply(in x, in inverse, out x);
		Field25519.ToBytes(in x, sharedSecret);
		point.ZeroMemory();
		x.ZeroMemory();
		z.ZeroMemory();
		numerator.ZeroMemory();
		denominator.ZeroMemory();
		inverse.ZeroMemory();
	}

	// Whether every shared secret with publicKey is all zeros: [8]P is the point at infinity for the point P of u-coordinate u on the curve or its twist.
	// Three doublings on the u-line give it without a square root, (x : z) taking 2P = ((x² − z²)² : 4xz(x² + Axz + z²)), and they take constant time.
	internal static bool IsSmallOrder(ReadOnlySpan<byte> publicKey)
	{
		Debug.Assert(publicKey.Length is PublicKeyLength);

		Field25519.FromBytes(publicKey, out Field25519 x);
		Field25519 z = Field25519.One;

		for (int i = 0; i < 3; ++i)
		{
			Field25519.Add(in x, in z, out Field25519 sum);
			Field25519.Subtract(in x, in z, out Field25519 difference);
			Field25519.Square(in sum, out sum);
			Field25519.Square(in difference, out difference);
			Field25519.Subtract(in sum, in difference, out Field25519 product);
			Field25519.Multiply(in sum, in difference, out x);
			// 4xz = (x + z)² − (x − z)², and x² + Axz + z² = (x − z)² + (A + 2)/4·4xz.
			Field25519.MultiplySmall(in product, 121666, out Field25519 scaled);
			Field25519.Add(in difference, in scaled, out scaled);
			Field25519.Multiply(in product, in scaled, out z);
		}

		return Field25519.IsZero(in z) is not 0;
	}

	// The DHKEM view of the key.
	// A public key comes from TryImportPublicKey, which rejects the points of small order, or from a private key, so the shared secrets below are never all zeros.
	static int IDiffieHellmanKey<X25519Key>.PrivateKeyLength => PrivateKeyLength;

	static int IDiffieHellmanKey<X25519Key>.PublicKeyLength => PublicKeyLength;

	static int IDiffieHellmanKey<X25519Key>.SharedSecretLength => SharedSecretLength;

	static bool IDiffieHellmanKey<X25519Key>.ClampsPrivateKey => true;

	static byte IDiffieHellmanKey<X25519Key>.PrivateKeyMask => 0xFF;

	static void IDiffieHellmanKey<X25519Key>.DeriveSharedSecret(in X25519Key privateKey, in X25519Key publicKey, Span<byte> destination)
	{
		privateKey.DeriveSharedSecret(in publicKey, destination);
	}

	static void IDiffieHellmanKey<X25519Key>.GenerateEphemeral(in X25519Key publicKey, Span<byte> ephemeralPublicKey, Span<byte> sharedSecret)
	{
		Debug.Assert(publicKey.HasPublicKey);

		using CryptoBuffer<byte> ephemeral = new(stackalloc byte[PrivateKeyLength]);
		SystemRandom.Fill(ephemeral.Span);
		DerivePublicKeyAndSharedSecret(ephemeral.Span, publicKey._publicKey, ephemeralPublicKey.Slice(0, PublicKeyLength), sharedSecret.Slice(0, SharedSecretLength));
	}

	private void SetKey(ReadOnlySpan<byte> privateKey)
	{
		DerivePublicKey(privateKey, _publicKey);
		privateKey.CopyTo(_privateKey);
		HasPrivateKey = true;
		HasPublicKey = true;
	}
}
