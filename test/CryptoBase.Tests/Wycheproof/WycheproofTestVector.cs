using CryptoBase.Hpke;
using System.IO.Compression;
using System.Text.Json.Serialization;

namespace CryptoBase.Tests.Wycheproof;

public enum WycheproofResult
{
	Valid,
	Invalid,

	Acceptable
}

public abstract record WycheproofTestVector
{
	public required int TcId { get; init; }

	// The key generation files have no flags, for which deserialization sets null.
	public string[] Flags { get => field ?? []; init; }

	public required WycheproofResult Result { get; init; }

	// A test can take the tests of several files, whose tcIds overlap.
	[JsonIgnore]
	public string Source { get; init; } = "";

	public sealed override string ToString()
	{
		return Flags is [] ? $"{Source} tcId {TcId}" : $"{Source} tcId {TcId}: {string.Join(", ", Flags)}";
	}
}

// Groups that hold shared data, such as a key, override Complete to include it in each test.
public record WycheproofTestGroup<T> where T : WycheproofTestVector
{
	public required T[] Tests { get; init; }

	public virtual T Complete(T test, string source)
	{
		return test with { Source = source };
	}
}

public sealed record AeadTestVector(byte[] Key, byte[] Iv, byte[] Aad, byte[] Msg, byte[] Ct, byte[] Tag) : WycheproofTestVector;

public sealed record IndCpaTestVector(byte[] Key, byte[] Iv, byte[] Msg, byte[] Ct) : WycheproofTestVector;

public sealed record MacTestVector(byte[] Key, byte[] Msg, byte[] Tag) : WycheproofTestVector;

// A keystream from the block counter of the vector, which is in little-endian order.
// A message that needs a block past the last counter is invalid and has no ciphertext.
public sealed record StreamCipherTestVector(byte[] Key, byte[] Iv, byte[] InitialCounter, byte[] Msg, byte[]? Ct = null) : WycheproofTestVector
{
	[JsonIgnore]
	public string Algorithm { get; init; } = "";
}

public sealed record StreamCipherTestGroup(string Algorithm) : WycheproofTestGroup<StreamCipherTestVector>
{
	public override StreamCipherTestVector Complete(StreamCipherTestVector test, string source)
	{
		return test with { Source = source, Algorithm = Algorithm };
	}
}

// KMAC encodes the output length L into its input, so the group's tag size, in bits, is the length the tag is computed for.
public sealed record KmacTestVector(byte[] Key, byte[] Msg, byte[] Tag) : WycheproofTestVector
{
	[JsonIgnore]
	public int TagSize { get; init; }
}

public sealed record KmacTestGroup(int TagSize) : WycheproofTestGroup<KmacTestVector>
{
	public override KmacTestVector Complete(KmacTestVector test, string source)
	{
		return test with { Source = source, TagSize = TagSize };
	}
}

public sealed record HkdfTestVector(byte[] Ikm, byte[] Salt, byte[] Info, int Size, byte[] Okm) : WycheproofTestVector;

// A message of HPKE in base mode, of an encapsulation or a decryption file: the group holds the suite.
// Only a decryption vector has skRm, and only a vector that an honest sender sealed has ikmE, the input of the DeriveKeyPair that gives the ephemeral key.
public sealed record HpkeTestVector(byte[] PkRm, byte[] Info, byte[] Aad, byte[] Pt, byte[] Enc, byte[] Ct, byte[]? SkRm = null, byte[]? IkmE = null) : WycheproofTestVector
{
	[JsonIgnore]
	public int KemId { get; init; }

	[JsonIgnore]
	public HpkeKdfId Kdf { get; init; }

	[JsonIgnore]
	public HpkeAeadId Aead { get; init; }
}

public sealed record HpkeTestGroup(int KemId, int KdfId, int AeadId) : WycheproofTestGroup<HpkeTestVector>
{
	public override HpkeTestVector Complete(HpkeTestVector test, string source)
	{
		return test with { Source = source, KemId = KemId, Kdf = (HpkeKdfId)KdfId, Aead = (HpkeAeadId)AeadId };
	}
}

// What one recipient context opens, in order.
// A decryption that fails is followed by one with the same sequence number.
public sealed record HpkeSequenceTestVector(byte[] SkRm, byte[] PkRm, byte[] Info, byte[] Enc, HpkeDecryption[] Decryptions, byte[]? IkmE = null) : WycheproofTestVector
{
	[JsonIgnore]
	public int KemId { get; init; }

	[JsonIgnore]
	public HpkeKdfId Kdf { get; init; }

	[JsonIgnore]
	public HpkeAeadId Aead { get; init; }
}

public sealed record HpkeDecryption(ulong SequenceNumber, byte[] Aad, byte[] Ct, byte[] Pt, WycheproofResult Result);

public sealed record HpkeSequenceTestGroup(int KemId, int KdfId, int AeadId) : WycheproofTestGroup<HpkeSequenceTestVector>
{
	public override HpkeSequenceTestVector Complete(HpkeSequenceTestVector test, string source)
	{
		return test with { Source = source, KemId = KemId, Kdf = (HpkeKdfId)KdfId, Aead = (HpkeAeadId)AeadId };
	}
}

// Ct is zlib-compressed.
// Only the valid and PartialPlaintext vectors describe a message: all of it, or the longest valid prefix.
public sealed record ChunkedEncryptionTestVector(byte[] Key, byte[] Ctx, byte[] Ct, int? MsgLength = null, byte[]? MsgSha512 = null) : WycheproofTestVector
{
	public byte[] DecompressCiphertext()
	{
		using ZLibStream zlib = new(new MemoryStream(Ct, false), CompressionMode.Decompress);
		using MemoryStream ciphertext = new();
		zlib.CopyTo(ciphertext);
		return ciphertext.ToArray();
	}
}

public sealed record ECCurveTestVector(string Name, string Oid, byte[] P, byte[] N, byte[] A, byte[] B, byte[] Gx, byte[] Gy, int H) : WycheproofTestVector;

public sealed record EcdhEcpointTestVector(byte[] Public, byte[] Private, byte[] Shared) : WycheproofTestVector;

public sealed record EcdhTestVector(byte[] Public, byte[] Private, byte[] Shared) : WycheproofTestVector;

// The raw keys and shared secret of an XDH computation, as RFC 7748 encodes them.
public sealed record XdhTestVector(byte[] Public, byte[] Private, byte[] Shared) : WycheproofTestVector;

public sealed record EcdsaVerifyTestVector(byte[] Msg, byte[] Sig) : WycheproofTestVector
{
	[JsonIgnore]
	public byte[] PublicKey { get; init; } = [];

	[JsonIgnore]
	public byte[] PublicKeyDer { get; init; } = [];

	[JsonIgnore]
	public string Sha { get; init; } = "";
}

public sealed record ECPublicKey(string Curve, byte[] Uncompressed);

public sealed record EcdsaVerifyTestGroup(ECPublicKey PublicKey, byte[] PublicKeyDer, string Sha) : WycheproofTestGroup<EcdsaVerifyTestVector>
{
	public override EcdsaVerifyTestVector Complete(EcdsaVerifyTestVector test, string source)
	{
		return test with { Source = source, PublicKey = PublicKey.Uncompressed, PublicKeyDer = PublicKeyDer, Sha = Sha };
	}
}

// A test of an RSA signature group, which holds the key and the hash: RSASSA-PKCS1-v1_5 generation and verification, and RSASSA-PSS verification, whose groups also hold the MGF1 hash and the salt length.
public sealed record RsaSignatureTestVector(string Comment, byte[] Msg, byte[] Sig) : WycheproofTestVector
{
	[JsonIgnore]
	public string GroupType { get; init; } = "";

	[JsonIgnore]
	public string Sha { get; init; } = "";

	[JsonIgnore]
	public string? MgfSha { get; init; }

	[JsonIgnore]
	public int? SaltLength { get; init; }

	// The SubjectPublicKeyInfo, with the RSASSA-PSS parameters in the files whose names end with _params.
	[JsonIgnore]
	public byte[] PublicKeyDer { get; init; } = [];

	// The RSAPublicKey.
	[JsonIgnore]
	public byte[] PublicKeyAsn { get; init; } = [];

	[JsonIgnore]
	public byte[]? PrivateKeyPkcs8 { get; init; }

	// An RSA PRIVATE KEY block.
	[JsonIgnore]
	public string? PrivateKeyPem { get; init; }
}

public sealed record RsaSignTestGroup(string Type, string Sha, byte[] KeyDer, byte[] KeyAsn, byte[] PrivateKeyPkcs8, string PrivateKeyPem) : WycheproofTestGroup<RsaSignatureTestVector>
{
	public override RsaSignatureTestVector Complete(RsaSignatureTestVector test, string source)
	{
		return test with { Source = source, GroupType = Type, Sha = Sha, PublicKeyDer = KeyDer, PublicKeyAsn = KeyAsn, PrivateKeyPkcs8 = PrivateKeyPkcs8, PrivateKeyPem = PrivateKeyPem };
	}
}

public sealed record RsaVerifyTestGroup(string Type, string Sha, byte[] PublicKeyDer, byte[] PublicKeyAsn, string? MgfSha = null, int? SLen = null) : WycheproofTestGroup<RsaSignatureTestVector>
{
	public override RsaSignatureTestVector Complete(RsaSignatureTestVector test, string source)
	{
		return test with { Source = source, GroupType = Type, Sha = Sha, MgfSha = MgfSha, SaltLength = SLen, PublicKeyDer = PublicKeyDer, PublicKeyAsn = PublicKeyAsn };
	}
}

// A test of an RSAES-OAEP decryption group, which holds the private key, the hash of the label and that of MGF1.
public sealed record RsaOaepTestVector(byte[] Msg, byte[] Ct, byte[] Label) : WycheproofTestVector
{
	[JsonIgnore]
	public string Sha { get; init; } = "";

	[JsonIgnore]
	public string MgfSha { get; init; } = "";

	[JsonIgnore]
	public byte[] PrivateKeyPkcs8 { get; init; } = [];
}

public sealed record RsaOaepTestGroup(string Sha, string MgfSha, byte[] PrivateKeyPkcs8) : WycheproofTestGroup<RsaOaepTestVector>
{
	public override RsaOaepTestVector Complete(RsaOaepTestVector test, string source)
	{
		return test with { Source = source, Sha = Sha, MgfSha = MgfSha, PrivateKeyPkcs8 = PrivateKeyPkcs8 };
	}
}

public sealed record EddsaVerifyTestVector(byte[] Msg, byte[] Sig) : WycheproofTestVector
{
	[JsonIgnore]
	public byte[] PublicKey { get; init; } = [];

	[JsonIgnore]
	public byte[] PublicKeyDer { get; init; } = [];
}

public sealed record EddsaPublicKey(string Curve, byte[] Pk);

public sealed record EddsaVerifyTestGroup(EddsaPublicKey PublicKey, byte[] PublicKeyDer) : WycheproofTestGroup<EddsaVerifyTestVector>
{
	public override EddsaVerifyTestVector Complete(EddsaVerifyTestVector test, string source)
	{
		return test with { Source = source, PublicKey = PublicKey.Pk, PublicKeyDer = PublicKeyDer };
	}
}

// Decapsulation after key generation from a seed; ek is missing where the seed has the wrong length.
public sealed record MLKemTestVector(byte[] Seed, byte[] C, byte[] K, byte[]? Ek = null) : WycheproofTestVector;

public sealed record MLKemEncapsTestVector(byte[] Ek, byte[] M, byte[] C, byte[] K) : WycheproofTestVector;

public sealed record MLKemKeyGenTestVector(byte[] Seed, byte[] Ek, byte[] Dk) : WycheproofTestVector;

// Only the valid vectors have K.
public sealed record MLKemDecapsValidationTestVector(byte[] Dk, byte[] Ek, byte[] C, byte[]? K = null) : WycheproofTestVector;

public sealed record MLDsaVerifyTestVector(byte[] Msg, byte[] Sig, byte[]? Ctx = null) : WycheproofTestVector
{
	[JsonIgnore]
	public byte[] PublicKey { get; init; } = [];

	[JsonIgnore]
	public byte[] PublicKeyDer { get; init; } = [];
}

public sealed record MLDsaVerifyTestGroup(byte[] PublicKey, byte[] PublicKeyDer) : WycheproofTestGroup<MLDsaVerifyTestVector>
{
	public override MLDsaVerifyTestVector Complete(MLDsaVerifyTestVector test, string source)
	{
		return test with { Source = source, PublicKey = PublicKey, PublicKeyDer = PublicKeyDer };
	}
}

// The Internal vectors sign μ and have no message.
// The invalid ones have no μ and an empty signature.
// rnd is zero unless given.
public sealed record MLDsaSignTestVector(byte[] Sig, byte[]? Msg = null, byte[]? Mu = null, byte[]? Ctx = null, byte[]? Rnd = null) : WycheproofTestVector
{
	// The group has the seed or the private key, by file.
	[JsonIgnore]
	public byte[]? PrivateSeed { get; init; }

	[JsonIgnore]
	public byte[]? PrivateKey { get; init; }

	// Missing or empty in some groups.
	[JsonIgnore]
	public byte[]? PrivateKeyPkcs8 { get; init; }

	// Missing where the private key has the wrong length.
	[JsonIgnore]
	public byte[]? PublicKey { get; init; }
}

public sealed record MLDsaSignSeedTestGroup(byte[] PrivateSeed, byte[]? PublicKey = null, byte[]? PrivateKeyPkcs8 = null) : WycheproofTestGroup<MLDsaSignTestVector>
{
	public override MLDsaSignTestVector Complete(MLDsaSignTestVector test, string source)
	{
		return test with { Source = source, PrivateSeed = PrivateSeed, PublicKey = PublicKey, PrivateKeyPkcs8 = PrivateKeyPkcs8 };
	}
}

public sealed record MLDsaSignNoSeedTestGroup(byte[] PrivateKey, byte[]? PublicKey = null) : WycheproofTestGroup<MLDsaSignTestVector>
{
	public override MLDsaSignTestVector Complete(MLDsaSignTestVector test, string source)
	{
		return test with { Source = source, PrivateKey = PrivateKey, PublicKey = PublicKey };
	}
}
