using CryptoBase.EllipticCurves.Curve448;
using System.Diagnostics.CodeAnalysis;

namespace CryptoBase.KeyAgreements.Xdh;

// The private key is any 56 bytes except the eight that clamp to 4L, kept as imported and clamped where it is used.
// The public key is a u-coordinate: canonical where the key derives it, the bytes as given where it was imported alone.
// Keep a key in one writable location and do not copy it: a copy keeps the private key where Clear cannot reach it.
internal struct X448Key : IDiffieHellmanKey<X448Key>
{
	internal const int PrivateKeyLength = 56;
	internal const int PublicKeyLength = 56;
	internal const int SharedSecretLength = 56;

	private InlineArray56<byte> _privateKey;
	private InlineArray56<byte> _publicKey;

	// id-X448 (RFC 8410 §3), whose parameters are absent.
	private static ReadOnlySpan<byte> AlgorithmIdentifier => [0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x6F];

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
	private readonly ReadOnlySpan<byte> PublicKey
	{
		get
		{
			Debug.Assert(HasPublicKey);

			return _publicKey;
		}
	}

	// Clamped, as X25519Key.GenerateKey is; a key that clamps to 4L, drawn with probability 2^−445, is drawn again.
	// If the first draw throws, the key stays as it was.
	internal void GenerateKey()
	{
		using CryptoBuffer<byte> privateKey = new(stackalloc byte[PrivateKeyLength]);

		do
		{
			SystemRandom.Fill(privateKey.Span);
			Clamp(privateKey.Span, privateKey.Span);
		}
		while (!TrySetKey(privateKey.Span));
	}

	internal void ImportPrivateKey(ReadOnlySpan<byte> source)
	{
		ArgumentOutOfRangeException.ThrowIfNotEqual(source.Length, PrivateKeyLength, nameof(source));

		if (!TrySetKey(source))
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
		if (KeyInfoDer.TryReadCurvePrivateKeyInfo(AlgorithmIdentifier, source, PrivateKeyLength, out ReadOnlySpan<byte> key, out ReadOnlySpan<byte> publicKey)
			&& TrySetKey(key) && (publicKey.IsEmpty || publicKey.SequenceEqual(PublicKey)))
		{
			return;
		}

		Clear();
		ThrowHelper.ThrowInvalidKey(nameof(source));
	}

	// False, with the key cleared, for the wrong length or a key that clamps to 4L.
	public bool TryImportPrivateKey(ReadOnlySpan<byte> source)
	{
		if (source.Length is PrivateKeyLength && TrySetKey(source))
		{
			return true;
		}

		Clear();
		return false;
	}

	// For a key without the private key, as an encapsulation key or a public key imported alone is: false, with the key cleared, for the wrong length or a point whose shared secret is all zeros with every private key.
	// The encoding is kept as given.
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

	// As stored, without clamping, as draft-ietf-hpke-hpke serializes it; RFC 9180, Sec. 7.1.2 clamps it instead, which gives the same key.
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
	internal readonly void DeriveSharedSecret(in X448Key peer, Span<byte> sharedSecret)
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

	// decodeScalar448 of RFC 7748 §5.
	internal static void Clamp(ReadOnlySpan<byte> privateKey, Span<byte> destination)
	{
		Debug.Assert(privateKey.Length is PrivateKeyLength && destination.Length is PrivateKeyLength);

		privateKey.CopyTo(destination);
		destination[0] &= 0xFC;
		destination[PrivateKeyLength - 1] |= 0x80;
	}

	// X448(k, 5) by the fixed-base multiplication on edwards448 and the 4-isogeny of RFC 7748 §4.2, which takes B to u = 5.
	// The product is the identity, which maps to 0, only for the clamped k = 4L, whose X448(k, 5) is 0 as well.
	internal static void DerivePublicKey(ReadOnlySpan<byte> privateKey, Span<byte> publicKey)
	{
		Debug.Assert(publicKey.Length is PublicKeyLength);

		using CryptoBuffer<byte> scalar = new(stackalloc byte[PrivateKeyLength]);
		Clamp(privateKey, scalar.Span);
		Edwards448.MultiplyBase(scalar.Span, out EdwardsPoint point);
		Edwards448.ToMontgomeryU(in point, publicKey);
		point.ZeroMemory();
	}

	// X448(k, u) into sharedSecret, unless the result is all zeros: then false, with sharedSecret unchanged.
	// The result is zero when the order of the peer point divides 4, or for a point of the curve when k is the clamped 4L; checking the result covers both.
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
		Field448.FromBytes(peerPublicKey, out Field448 u);
		Curve448KernelDispatch.Ladder(scalar.Span, in u, out Field448 x, out Field448 z);
		Field448.Invert(in z, out z);
		Field448.Multiply(in x, in z, out x);
		Field448.ToBytes(in x, secret.Span);
		x.ZeroMemory();
		z.ZeroMemory();

		if (FixedTime.Accumulate(secret.Span) is 0)
		{
			return false;
		}

		secret.Span.CopyTo(sharedSecret);
		return true;
	}

	// X448(k, 5) into publicKey and X448(k, u) into sharedSecret, for a peer key not of small order, with one inversion: 1/(X·z) gives 1/X for the isogeny u = (Y/X)² and 1/z for the ladder.
	// Unless k is the clamped 4L, neither factor is 0: X is 0 only for the identity, and z only if L | k on the curve or L' | k on the twist, whose prime L' > 2^446 divides no clamped k.
	// For 4L, false, with neither buffer written.
	internal static bool TryDerivePublicKeyAndSharedSecret(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> peerPublicKey, Span<byte> publicKey, Span<byte> sharedSecret)
	{
		Debug.Assert(peerPublicKey.Length is PublicKeyLength && publicKey.Length is PublicKeyLength && sharedSecret.Length is SharedSecretLength);

		using CryptoBuffer<byte> scalar = new(stackalloc byte[PrivateKeyLength]);
		Clamp(privateKey, scalar.Span);
		Edwards448.MultiplyBase(scalar.Span, out EdwardsPoint point);
		Field448.FromBytes(peerPublicKey, out Field448 u);
		Curve448KernelDispatch.Ladder(scalar.Span, in u, out Field448 x, out Field448 z);
		bool valid = Field448.IsZero(in point.X) is 0;
		Field448.Multiply(in point.X, in z, out Field448 inverse);
		Field448.Invert(in inverse, out inverse);
		Field448.Multiply(in inverse, in z, out z);
		Field448.Multiply(in inverse, in point.X, out inverse);
		Field448.Multiply(in point.Y, in z, out z);
		Field448.Square(in z, out z);
		Field448.Multiply(in x, in inverse, out x);

		if (valid)
		{
			Field448.ToBytes(in z, publicKey);
			Field448.ToBytes(in x, sharedSecret);
		}

		point.ZeroMemory();
		x.ZeroMemory();
		z.ZeroMemory();
		inverse.ZeroMemory();
		return valid;
	}

	// As TryDerivePublicKeyAndSharedSecret, with X448(s, u) for AuthEncap's sender key s after X448(k, u) in sharedSecrets; 1/(X·z·z') gives all three inverses.
	// z' is not 0, as the clamped s of a private key is not 4L.
	internal static bool TryDerivePublicKeyAndSharedSecrets(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> senderPrivateKey, ReadOnlySpan<byte> peerPublicKey, Span<byte> publicKey, Span<byte> sharedSecrets)
	{
		Debug.Assert(senderPrivateKey.Length is PrivateKeyLength && peerPublicKey.Length is PublicKeyLength && publicKey.Length is PublicKeyLength && sharedSecrets.Length is 2 * SharedSecretLength);

		using CryptoBuffer<byte> scalar = new(stackalloc byte[PrivateKeyLength]);
		Clamp(privateKey, scalar.Span);
		Edwards448.MultiplyBase(scalar.Span, out EdwardsPoint point);
		Field448.FromBytes(peerPublicKey, out Field448 u);
		Curve448KernelDispatch.Ladder(scalar.Span, in u, out Field448 x, out Field448 z);
		Clamp(senderPrivateKey, scalar.Span);
		Curve448KernelDispatch.Ladder(scalar.Span, in u, out Field448 senderX, out Field448 senderZ);
		bool valid = Field448.IsZero(in point.X) is 0;
		Field448.Multiply(in point.X, in z, out Field448 product);
		Field448.Multiply(in product, in senderZ, out Field448 inverse);
		Field448.Invert(in inverse, out inverse);
		Field448.Multiply(in inverse, in product, out product);
		Field448.Multiply(in senderX, in product, out senderX);
		Field448.Multiply(in inverse, in senderZ, out inverse);
		Field448.Multiply(in inverse, in z, out z);
		Field448.Multiply(in inverse, in point.X, out inverse);
		Field448.Multiply(in point.Y, in z, out z);
		Field448.Square(in z, out z);
		Field448.Multiply(in x, in inverse, out x);

		if (valid)
		{
			Field448.ToBytes(in z, publicKey);
			Field448.ToBytes(in x, sharedSecrets.Slice(0, SharedSecretLength));
			Field448.ToBytes(in senderX, sharedSecrets.Slice(SharedSecretLength));
		}

		point.ZeroMemory();
		x.ZeroMemory();
		z.ZeroMemory();
		senderX.ZeroMemory();
		senderZ.ZeroMemory();
		product.ZeroMemory();
		inverse.ZeroMemory();
		return valid;
	}

	// X448(k, u) ‖ X448(k, u') into sharedSecrets, for a sender key u' not of small order, unless the first is all zeros: then false, with sharedSecrets unchanged.
	// 1/(z·z') gives both inverses; z = 0, the one way for the first to fail, zeroes both results, and z' is not 0, as in TryDerivePublicKeyAndSharedSecret.
	// The peer key is read in full before sharedSecrets is written, so the two may overlap.
	internal static bool TryDeriveSharedSecrets(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> peerPublicKey, ReadOnlySpan<byte> senderPublicKey, Span<byte> sharedSecrets)
	{
		Debug.Assert(privateKey.Length is PrivateKeyLength && senderPublicKey.Length is PublicKeyLength && sharedSecrets.Length >= 2 * SharedSecretLength);

		if (peerPublicKey.Length is not PublicKeyLength)
		{
			return false;
		}

		using CryptoBuffer<byte> scalar = new(stackalloc byte[PrivateKeyLength]);
		using CryptoBuffer<byte> secrets = new(stackalloc byte[2 * SharedSecretLength]);
		Clamp(privateKey, scalar.Span);
		Field448.FromBytes(peerPublicKey, out Field448 u);
		Curve448KernelDispatch.Ladder(scalar.Span, in u, out Field448 x, out Field448 z);
		Field448.FromBytes(senderPublicKey, out u);
		Curve448KernelDispatch.Ladder(scalar.Span, in u, out Field448 senderX, out Field448 senderZ);
		Field448.Multiply(in z, in senderZ, out Field448 inverse);
		Field448.Invert(in inverse, out inverse);
		Field448.Multiply(in inverse, in senderZ, out senderZ);
		Field448.Multiply(in inverse, in z, out z);
		Field448.Multiply(in x, in senderZ, out x);
		Field448.Multiply(in senderX, in z, out senderX);
		Field448.ToBytes(in x, secrets.Span.Slice(0, SharedSecretLength));
		Field448.ToBytes(in senderX, secrets.Span.Slice(SharedSecretLength));
		x.ZeroMemory();
		z.ZeroMemory();
		senderX.ZeroMemory();
		senderZ.ZeroMemory();
		inverse.ZeroMemory();

		if (FixedTime.Accumulate(secrets.Span.Slice(0, SharedSecretLength)) is 0)
		{
			return false;
		}

		secrets.Span.CopyTo(sharedSecrets);
		return true;
	}

	// The DHKEM view of the key.
	// A public key comes from TryImportPublicKey, which rejects the points of small order, or from a private key, so the shared secrets below are never all zeros.
	static int IDiffieHellmanKey<X448Key>.PrivateKeyLength => PrivateKeyLength;

	static int IDiffieHellmanKey<X448Key>.PublicKeyLength => PublicKeyLength;

	static int IDiffieHellmanKey<X448Key>.SharedSecretLength => SharedSecretLength;

	static bool IDiffieHellmanKey<X448Key>.ClampsPrivateKey => true;

	static byte IDiffieHellmanKey<X448Key>.PrivateKeyMask => 0xFF;

	static void IDiffieHellmanKey<X448Key>.DeriveSharedSecret(in X448Key privateKey, in X448Key publicKey, Span<byte> destination)
	{
		privateKey.DeriveSharedSecret(in publicKey, destination);
	}

	// A key clamped to 4L, drawn with probability 2^−445, is drawn again; the branch reveals only that a discarded key was bad.
	static void IDiffieHellmanKey<X448Key>.GenerateEphemeral(in X448Key publicKey, Span<byte> ephemeralPublicKey, Span<byte> sharedSecret)
	{
		Debug.Assert(publicKey.HasPublicKey);

		using CryptoBuffer<byte> ephemeral = new(stackalloc byte[PrivateKeyLength]);

		do
		{
			SystemRandom.Fill(ephemeral.Span);
		}
		while (!TryDerivePublicKeyAndSharedSecret(ephemeral.Span, publicKey._publicKey, ephemeralPublicKey.Slice(0, PublicKeyLength), sharedSecret.Slice(0, SharedSecretLength)));
	}

	// As GenerateEphemeral, with the sender's shared secret after the ephemeral one, from the same inversion.
	static void IDiffieHellmanKey<X448Key>.GenerateEphemeral(in X448Key publicKey, in X448Key sender, Span<byte> ephemeralPublicKey, Span<byte> sharedSecrets)
	{
		Debug.Assert(publicKey.HasPublicKey && sender.HasPrivateKey);

		using CryptoBuffer<byte> ephemeral = new(stackalloc byte[PrivateKeyLength]);

		do
		{
			SystemRandom.Fill(ephemeral.Span);
		}
		while (!TryDerivePublicKeyAndSharedSecrets(ephemeral.Span, sender._privateKey, publicKey._publicKey, ephemeralPublicKey.Slice(0, PublicKeyLength), sharedSecrets.Slice(0, 2 * SharedSecretLength)));
	}

	static bool IDiffieHellmanKey<X448Key>.TryDeriveSharedSecrets(ref X448Key privateKey, ReadOnlySpan<byte> peerPublicKey, in X448Key publicKey, Span<byte> sharedSecrets)
	{
		Debug.Assert(privateKey.HasPrivateKey && publicKey.HasPublicKey);

		return TryDeriveSharedSecrets(privateKey._privateKey, peerPublicKey, publicKey._publicKey, sharedSecrets);
	}

	// Whether every shared secret with publicKey is all zeros: [4]P is the point at infinity, which holds just for u = 0 and u = ±1, as u² + Au + 1 has no root.
	// The test is u³ − u = 0 on the reduced u, in constant time.
	private static bool IsSmallOrder(ReadOnlySpan<byte> publicKey)
	{
		Debug.Assert(publicKey.Length is PublicKeyLength);

		Field448.FromBytes(publicKey, out Field448 u);
		Field448.Square(in u, out Field448 product);
		Field448.Subtract(in product, in Field448.One, out product);
		Field448.Multiply(in u, in product, out product);
		return Field448.IsZero(in product) is not 0;
	}

	// The eight values that clamp to 4L are the private keys whose public key is 0, which ImportPublicKey rejects as of small order,
	// and whose shared secret is 0 with every point of the curve: false for them, with the key cleared.
	// The branch reveals only that the key was one of them.
	private bool TrySetKey(ReadOnlySpan<byte> privateKey)
	{
		SetKey(privateKey);

		if (FixedTime.Accumulate(_publicKey) is 0)
		{
			Clear();
			return false;
		}

		return true;
	}

	private void SetKey(ReadOnlySpan<byte> privateKey)
	{
		DerivePublicKey(privateKey, _publicKey);
		privateKey.CopyTo(_privateKey);
		HasPrivateKey = true;
		HasPublicKey = true;
	}
}
