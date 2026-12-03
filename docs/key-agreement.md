# Key agreement

[Back to documentation](README.md)

| Type | Namespace | Private key | Public key | Shared secret |
| --- | --- | ---: | ---: | ---: |
| `EcdhP256` | `CryptoBase.KeyAgreements.Ecdh` | 32 bytes | 65 bytes | 32 bytes |
| `EcdhP384` | `CryptoBase.KeyAgreements.Ecdh` | 48 bytes | 97 bytes | 48 bytes |
| `EcdhP521` | `CryptoBase.KeyAgreements.Ecdh` | 66 bytes | 133 bytes | 66 bytes |
| `EcdhSM2` ([SM2](sm2.md#ecdh)) | `CryptoBase.KeyAgreements.Ecdh` | 32 bytes | 65 bytes | 32 bytes |
| `X25519` | `CryptoBase.KeyAgreements.Xdh` | 32 bytes | 32 bytes | 32 bytes |
| `X448` | `CryptoBase.KeyAgreements.Xdh` | 56 bytes | 56 bytes | 56 bytes |

## ECDH

```csharp
using System.Security.Cryptography;
using CryptoBase.KeyAgreements.Ecdh;

using EcdhP256 alice = EcdhP256.GenerateKey();
using EcdhP256 bob = EcdhP256.GenerateKey();

// Public key: uncompressed, 0x04 ‖ x ‖ y.
byte[] alicePublicKey = new byte[EcdhP256.PublicKeyLength];
byte[] bobPublicKey = new byte[EcdhP256.PublicKeyLength];
alice.ExportPublicKey(alicePublicKey);
bob.ExportPublicKey(bobPublicKey);

// The shared secret is the x-coordinate of the shared point. One instance may export and derive on several threads at once.
byte[] aliceSecret = new byte[EcdhP256.SharedSecretLength];

if (!alice.TryDeriveSharedSecret(bobPublicKey, aliceSecret))
{
    // The peer public key has the wrong length or is not an uncompressed point on the curve; aliceSecret is unchanged.
    throw new CryptographicException("Invalid public key.");
}

byte[] bobSecret = new byte[EcdhP256.SharedSecretLength];
bob.TryDeriveSharedSecret(alicePublicKey, bobSecret); // true; bobSecret equals aliceSecret
```

### Keys

```csharp
// Private key: big-endian, PrivateKeyLength bytes.
byte[] privateKey = new byte[EcdhP256.PrivateKeyLength];
alice.ExportPrivateKey(privateKey);

// The wrong length or an invalid private key throws ArgumentException.
using EcdhP256 restored = EcdhP256.ImportPrivateKey(privateKey);

// A public key alone gives an instance without the private key; a public key that TryDeriveSharedSecret would reject throws ArgumentException.
using EcdhP256 publicKeyOnly = EcdhP256.ImportPublicKey(alicePublicKey);
bool hasPrivateKey = publicKeyOnly.HasPrivateKey; // false

// SubjectPublicKeyInfo and PKCS #8 with id-ecPublicKey and the named curve (RFC 5480), as ECDSA and SM2 keys take them,
// so a key moves unchanged between EcdhP256 and EcdsaP256, or EcdhSM2 and SM2Key. The PKCS #8 export holds the
// ECPrivateKey (RFC 5915) with the curve and the public key; the import also takes one without them, but rejects
// either if it does not match. id-ecDH, explicit curve parameters and compressed points throw ArgumentException.
byte[] spki = new byte[bob.SubjectPublicKeyInfoLength];
bob.ExportSubjectPublicKeyInfo(spki);
byte[] pkcs8 = new byte[alice.Pkcs8PrivateKeyLength];
alice.ExportPkcs8PrivateKey(pkcs8);

using EcdhP256 fromPkcs8 = EcdhP256.ImportPkcs8PrivateKey(pkcs8);

// A peer's SubjectPublicKeyInfo gives an instance without the private key, which derives directly: both imports checked their keys, so this cannot fail.
using EcdhP256 peer = EcdhP256.ImportSubjectPublicKeyInfo(spki);
byte[] secret = new byte[EcdhP256.SharedSecretLength];
int written = fromPkcs8.DeriveSharedSecret(peer, secret); // SharedSecretLength; secret equals aliceSecret
```

An instance without the private key throws `InvalidOperationException` for every operation that needs it.
An SM2 signing key rejects the private key n − 1, for which 1 + d has no inverse, so `SM2Key.ImportPkcs8PrivateKey` throws for an `EcdhSM2` key with that private key.

## X25519 and X448 (RFC 7748, RFC 8410)

```csharp
using System.Security.Cryptography;
using CryptoBase.KeyAgreements.Xdh;

using X25519 alice = X25519.GenerateKey();
using X25519 bob = X25519.GenerateKey();

// Public key: the u-coordinate, 32 little-endian bytes.
byte[] alicePublicKey = new byte[X25519.PublicKeyLength];
byte[] bobPublicKey = new byte[X25519.PublicKeyLength];
alice.ExportPublicKey(alicePublicKey);
bob.ExportPublicKey(bobPublicKey);

// One instance may export and derive on several threads at once.
byte[] aliceSecret = new byte[X25519.SharedSecretLength];

if (!alice.TryDeriveSharedSecret(bobPublicKey, aliceSecret))
{
    // The peer public key has the wrong length or a point of small order; aliceSecret is unchanged.
    // Any other 32 bytes are accepted.
    throw new CryptographicException("Invalid public key.");
}

byte[] bobSecret = new byte[X25519.SharedSecretLength];
bob.TryDeriveSharedSecret(alicePublicKey, bobSecret); // true; bobSecret equals aliceSecret

// Private key: any 32 bytes. It is clamped when used; ExportPrivateKey writes back the bytes that were imported.
byte[] privateKey = new byte[X25519.PrivateKeyLength];
alice.ExportPrivateKey(privateKey);

// Only the wrong length throws ArgumentException.
using X25519 restored = X25519.ImportPrivateKey(privateKey);

// A public key alone gives an instance without the private key, which exports the bytes as given.
// The wrong length or a point of small order throws ArgumentException.
using X25519 publicKeyOnly = X25519.ImportPublicKey(bobPublicKey);

// SubjectPublicKeyInfo and PKCS #8 (RFC 8410). The PKCS #8 export holds only the private key;
// the import also accepts a key with the public key, but throws if it does not match.
byte[] spki = new byte[bob.SubjectPublicKeyInfoLength];
bob.ExportSubjectPublicKeyInfo(spki);
byte[] pkcs8 = new byte[alice.Pkcs8PrivateKeyLength];
alice.ExportPkcs8PrivateKey(pkcs8);

using X25519 peer = X25519.ImportSubjectPublicKeyInfo(spki); // holds no private key
using X25519 fromPkcs8 = X25519.ImportPkcs8PrivateKey(pkcs8);

// An imported peer derives directly: both imports checked their keys, so this cannot fail.
byte[] secret = new byte[X25519.SharedSecretLength];
int written = fromPkcs8.DeriveSharedSecret(peer, secret); // SharedSecretLength; secret equals aliceSecret
```

`X448` works the same way, with these differences:

| | `X25519` | `X448` |
| --- | --- | --- |
| Private key, public key, shared secret | 32 bytes each | 56 bytes each |
| Public key | the top bit is ignored | every bit counts |
| Private keys | any 32 bytes | any 56 bytes except the 8 that clamp to 4L, whose public key would be 0: `ImportPrivateKey` and `ImportPkcs8PrivateKey` throw `ArgumentException` for them, and `GenerateKey` never yields one |
| Public keys of small order, which `ImportPublicKey` and `ImportSubjectPublicKeyInfo` reject and `TryDeriveSharedSecret` returns `false` for | 0, 1, p − 1 and the two u-coordinates of order 8, with 0 and 1 also as p and p + 1, each with the top bit clear or set | 0, 1 and p − 1, with 0 and 1 also as p and p + 1 |

## Generic code

```csharp
using System.Security.Cryptography;
using CryptoBase.Abstractions.KeyAgreements;
using CryptoBase.KeyAgreements.Ecdh;

// The ECDH types, X25519 and X448 implement IKeyAgreement<TSelf>, which extends IDerKey<TSelf> for SubjectPublicKeyInfo and PKCS #8.
static byte[] ExportPublicKey<T>(T key) where T : class, IKeyAgreement<T>
{
    byte[] publicKey = new byte[T.PublicKeyLength];
    key.ExportPublicKey(publicKey);
    return publicKey;
}

static byte[] DeriveSharedSecret<T>(T key, ReadOnlySpan<byte> peerPublicKey) where T : class, IKeyAgreement<T>
{
    byte[] sharedSecret = new byte[T.SharedSecretLength];

    if (!key.TryDeriveSharedSecret(peerPublicKey, sharedSecret))
    {
        throw new CryptographicException("Invalid public key.");
    }

    return sharedSecret;
}

using EcdhP256 alice = EcdhP256.GenerateKey();
using EcdhP256 bob = EcdhP256.GenerateKey();

byte[] aliceSecret = DeriveSharedSecret(alice, ExportPublicKey(bob));
byte[] bobSecret = DeriveSharedSecret(bob, ExportPublicKey(alice)); // equal to aliceSecret
```
