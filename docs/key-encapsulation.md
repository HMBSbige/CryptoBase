# Key encapsulation

[Back to documentation](README.md)

| Type | Namespace | Encapsulation key | Decapsulation key | Ciphertext | Shared secret | Private seed |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| `MLKem512` | `CryptoBase.Kems.MLKem` | 800 bytes | 1632 bytes | 768 bytes | 32 bytes | 64 bytes |
| `MLKem768` | `CryptoBase.Kems.MLKem` | 1184 bytes | 2400 bytes | 1088 bytes | 32 bytes | 64 bytes |
| `MLKem1024` | `CryptoBase.Kems.MLKem` | 1568 bytes | 3168 bytes | 1568 bytes | 32 bytes | 64 bytes |
| `SecP256r1MLKem768` | `CryptoBase.Kems.Hybrid` | 1249 bytes | 2432 bytes | 1153 bytes | 64 bytes | 96 bytes |
| `SecP384r1MLKem1024` | `CryptoBase.Kems.Hybrid` | 1665 bytes | 3216 bytes | 1665 bytes | 80 bytes | 112 bytes |
| `X25519MLKem768` | `CryptoBase.Kems.Hybrid` | 1216 bytes | 2432 bytes | 1120 bytes | 64 bytes | 96 bytes |

## ML-KEM

```csharp
using System.Security.Cryptography;
using CryptoBase.Kems.MLKem;

// Receiver.
using MLKem768 receiver = MLKem768.GenerateKey();
byte[] encapsulationKey = new byte[MLKem768.EncapsulationKeyLength];
receiver.ExportEncapsulationKey(encapsulationKey);

// Sender. ciphertext and sharedSecret must not overlap.
byte[] ciphertext = new byte[MLKem768.CiphertextLength];
byte[] senderSecret = new byte[MLKem768.SharedSecretLength];

using (MLKem768 sender = MLKem768.ImportEncapsulationKey(encapsulationKey))
{
    sender.Encapsulate(ciphertext, senderSecret);
}

// Receiver. One instance may encapsulate and decapsulate on several threads at once;
// an instance imported from an encapsulation key alone throws InvalidOperationException.
byte[] receiverSecret = new byte[MLKem768.SharedSecretLength];

if (!receiver.TryDecapsulate(ciphertext, receiverSecret))
{
    // The ciphertext has the wrong length; receiverSecret is unchanged.
    throw new CryptographicException("Invalid ciphertext.");
}

// receiverSecret equals senderSecret. For a changed ciphertext of the right length, TryDecapsulate returns true
// and writes a pseudorandom value instead.
```

### Keys

```csharp
using System.Security.Cryptography;

// Private seed, PrivateSeedLength bytes.
byte[] seed = new byte[MLKem768.PrivateSeedLength];
key.ExportPrivateSeed(seed);
using MLKem768 fromSeed = MLKem768.ImportPrivateSeed(seed);

// Expanded decapsulation key; an instance imported from it has no seed.
byte[] decapsulationKey = new byte[MLKem768.DecapsulationKeyLength];
key.ExportDecapsulationKey(decapsulationKey);
using MLKem768 fromDecapsulationKey = MLKem768.ImportDecapsulationKey(decapsulationKey);

// What an instance holds; exporting anything else throws InvalidOperationException.
// Imports throw ArgumentException for the wrong length or a key that fails the checks of FIPS 203, Secs. 7.2 and 7.3,
// or, for a decapsulation key, the pairwise consistency test of Sec. 7.1.
bool hasSeed = key.HasPrivateSeed; // GenerateKey, ImportPrivateSeed
bool hasDecapsulationKey = key.HasDecapsulationKey; // also ImportDecapsulationKey

// SubjectPublicKeyInfo and PKCS #8 (RFC 9935). The PKCS #8 export holds the seed if the instance has one,
// and the decapsulation key otherwise; the import accepts the seed, the decapsulation key or both, which must agree.
byte[] spki = new byte[key.SubjectPublicKeyInfoLength];
key.ExportSubjectPublicKeyInfo(spki);
byte[] pkcs8 = new byte[key.Pkcs8PrivateKeyLength];
key.ExportPkcs8PrivateKey(pkcs8);

using MLKem768 fromSpki = MLKem768.ImportSubjectPublicKeyInfo(spki); // encapsulation key only
using MLKem768 fromPkcs8 = MLKem768.ImportPkcs8PrivateKey(pkcs8);

string publicPem = PemEncoding.WriteString("PUBLIC KEY", spki);
string privatePem = PemEncoding.WriteString("PRIVATE KEY", pkcs8);
```

## Hybrid KEMs

The encodings and shared secrets are those of the TLS groups SecP256r1MLKEM768, SecP384r1MLKEM1024 and X25519MLKEM768. In `SecP256r1MLKem768` and `SecP384r1MLKem1024`, each value is its elliptic curve part followed by its ML-KEM part:

| Value | Elliptic curve part | ML-KEM part |
| --- | --- | --- |
| Encapsulation key | The public key, `0x04 ‖ x ‖ y` | The encapsulation key |
| Ciphertext | An ephemeral public key, `0x04 ‖ x ‖ y` | The ciphertext |
| Shared secret | The x-coordinate of the shared point, 32 or 48 big-endian bytes | The shared secret |
| Private seed | The private key, a big-endian integer | The private seed |
| Decapsulation key | The private key, a big-endian integer | The decapsulation key |

`X25519MLKem768` puts the ML-KEM part first, as the TLS group X25519MLKEM768 does:

| Value | ML-KEM part | X25519 part |
| --- | --- | --- |
| Encapsulation key | The encapsulation key | The public key, 32 bytes |
| Ciphertext | The ciphertext | An ephemeral public key, 32 bytes |
| Shared secret | The shared secret | The X25519 shared secret, 32 bytes |
| Private seed | The private seed | The private key, any 32 bytes |
| Decapsulation key | The decapsulation key | The private key, any 32 bytes |

```csharp
using CryptoBase.Kems.Hybrid;

// Used like the ML-KEM types.
using SecP256r1MLKem768 receiver = SecP256r1MLKem768.GenerateKey();

// TryDecapsulate also returns false if the ephemeral public key is not an uncompressed point on the curve.
bool valid = receiver.TryDecapsulate(ciphertext, sharedSecret);

// The private seed and the decapsulation key are formats of this library; not every private seed of the right length is valid.
using SecP256r1MLKem768 fromSeed = SecP256r1MLKem768.ImportPrivateSeed(seed);

// X25519MLKem768: ImportEncapsulationKey throws ArgumentException for an X25519 public key of small order, and
// TryDecapsulate returns false for such an ephemeral public key. Any 32 bytes are a valid X25519 private key.
using X25519MLKem768 x25519Receiver = X25519MLKem768.GenerateKey();
bool x25519Valid = x25519Receiver.TryDecapsulate(x25519Ciphertext, x25519SharedSecret);
```

## Generic code

```csharp
using System.Security.Cryptography;
using CryptoBase.Abstractions.Kems;
using CryptoBase.Kems.MLKem;

// The ML-KEM and hybrid types implement IKem<TSelf>. The ML-KEM types also implement IDerKey<TSelf> for SubjectPublicKeyInfo
// and PKCS #8; the hybrid KEMs have no standard DER encodings.
static byte[] Encapsulate<T>(ReadOnlySpan<byte> encapsulationKey, Span<byte> sharedSecret) where T : class, IKem<T>
{
    using T kem = T.ImportEncapsulationKey(encapsulationKey);

    byte[] ciphertext = new byte[T.CiphertextLength];
    kem.Encapsulate(ciphertext, sharedSecret);
    return ciphertext;
}

static byte[] Decapsulate<T>(T kem, ReadOnlySpan<byte> ciphertext) where T : class, IKem<T>
{
    byte[] sharedSecret = new byte[T.SharedSecretLength];

    if (!kem.TryDecapsulate(ciphertext, sharedSecret))
    {
        throw new CryptographicException("Invalid ciphertext.");
    }

    return sharedSecret;
}

using MLKem1024 receiver = MLKem1024.GenerateKey();
byte[] encapsulationKey = new byte[MLKem1024.EncapsulationKeyLength];
receiver.ExportEncapsulationKey(encapsulationKey);

byte[] sharedSecret = new byte[MLKem1024.SharedSecretLength];
byte[] ciphertext = Encapsulate<MLKem1024>(encapsulationKey, sharedSecret);

byte[] receiverSecret = Decapsulate(receiver, ciphertext); // equal to sharedSecret
```
