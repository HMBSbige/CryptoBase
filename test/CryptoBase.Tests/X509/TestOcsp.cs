using CryptoBase.Abstractions.Signatures;
using CryptoBase.Signatures;
using CryptoBase.X509;
using System.Security.Cryptography;
using static CryptoBase.Tests.TestUtils;
using static CryptoBase.Tests.X509.X509TestUtils;

namespace CryptoBase.Tests.X509;

internal static class TestOcsp
{
	public const string BasicOid = "1.3.6.1.5.5.7.48.1.1";
	public const string NonceOid = "1.3.6.1.5.5.7.48.1.2";
	public const string NoCheckOid = "1.3.6.1.5.5.7.48.1.5";
	public const string CrlReferenceOid = "1.3.6.1.5.5.7.48.1.3";
	public const string ArchiveCutoffOid = "1.3.6.1.5.5.7.48.1.6";
	public const string ExtendedRevokeOid = "1.3.6.1.5.5.7.48.1.9";
	public const string OcspSigningOid = "1.3.6.1.5.5.7.3.9";

	public static readonly byte[] Good = [0x80, 0x00];

	public static readonly byte[] UnknownStatus = [0x82, 0x00];

	public static readonly byte[] EcdsaSha256 = Sequence(Oid("1.2.840.10045.4.3.2"));

	// The CA of OcspVectors.
	public static readonly Certificate CA = Certificate.DecodePem(OcspVectors.CA);

	// A response of OcspVectors, every one of which is of the basic type.
	public static OcspResponse.Basic Vector(string response)
	{
		return OcspResponse.Decode(Convert.FromBase64String(response)) as OcspResponse.Basic ?? throw new InvalidOperationException("The vector is not of the basic type.");
	}

	public static RevocationResult CheckOcsp(OcspResponse response, Certificate certificate, Certificate issuer, DateTimeOffset time)
	{
		using ISignatureKey issuerKey = SignatureKey.ImportSubjectPublicKeyInfo(issuer.PublicKeyInfo.Encoded.Span);
		return RevocationChecker.CheckOcsp(response, certificate, issuer, issuerKey, SignatureKey.ImportSubjectPublicKeyInfo, time, CertificateAlgorithmPolicy.Default, []);
	}

	public static TestPki.Template ResponderTemplate(ISignatureKey key)
	{
		return new TestPki.Template { Subject = Name("CN=Delegated Responder"), SubjectPublicKeyInfo = ExportSubjectPublicKeyInfo(key), Extensions = [TestPki.ExtendedKeyUsage(OcspSigningOid)] };
	}

	public static Basic DelegatedResponse(byte[] certificateId, Certificate responder)
	{
		return new Basic
		{
			ResponderId = ResponderByKey(responder),
			Certificates = [responder.Encoded.ToArray()],
			Responses = [new SingleEntry { CertificateId = certificateId }.Encode()]
		};
	}

	public static byte[] Revoked(DateTimeOffset time, byte? reason = null)
	{
		return Tlv(0xA1, Time(time, generalized: true), reason is { } value ? Tlv(0xA0, [0x0A, 0x01, value]) : []);
	}

	// The fields of a SingleResponse, each a DER TLV; a null field is left out.
	public sealed record SingleEntry
	{
		public required byte[] CertificateId { get; init; }

		public byte[] Status { get; init; } = Good;

		public byte[] ThisUpdate { get; init; } = Time(Now.AddMinutes(-1), generalized: true);

		public byte[]? NextUpdate { get; init; } = Time(Now.AddHours(1), generalized: true);

		public byte[][]? Extensions { get; init; }

		public byte[] Encode()
		{
			return Sequence(
				CertificateId,
				Status,
				ThisUpdate,
				NextUpdate is null ? [] : Tlv(0xA0, NextUpdate),
				Extensions is null ? [] : Tlv(0xA1, Sequence(Extensions)));
		}
	}

	// The fields of a BasicOCSPResponse, signed with key unless Signature is set.
	public sealed record Basic
	{
		public byte[]? Version { get; init; }

		public required byte[] ResponderId { get; init; }

		public byte[] ProducedAt { get; init; } = Time(Now.AddMinutes(-1), generalized: true);

		public required byte[][] Responses { get; init; }

		public byte[][]? Extensions { get; init; }

		public byte[] SignatureAlgorithm { get; init; } = EcdsaSha256;

		public byte[]? Signature { get; init; }

		public byte[][]? Certificates { get; init; }

		public byte[] ResponseData()
		{
			return Sequence(
				Version is null ? [] : Tlv(0xA0, Version),
				ResponderId,
				ProducedAt,
				Sequence(Responses),
				Extensions is null ? [] : Tlv(0xA1, Sequence(Extensions)));
		}

		public byte[] Encode(ISignatureKey key, SignatureAlgorithm algorithm = CryptoBase.Abstractions.Signatures.SignatureAlgorithm.EcdsaSha256)
		{
			byte[] tbs = ResponseData();
			byte[] signature = Signature ?? Signatures.SignatureTestUtils.Sign(key, algorithm, tbs);
			byte[] basic = Sequence(tbs, SignatureAlgorithm, Tlv(0x03, [0x00], signature), Certificates is null ? [] : Tlv(0xA0, Sequence(Certificates)));
			return Successful(BasicOid, basic);
		}

		public OcspResponse.Basic Decode(ISignatureKey key, SignatureAlgorithm algorithm = CryptoBase.Abstractions.Signatures.SignatureAlgorithm.EcdsaSha256)
		{
			return OcspResponse.Decode(Encode(key, algorithm)) as OcspResponse.Basic ?? throw new InvalidOperationException("The response is not of the basic type.");
		}
	}

	public static byte[] Successful(string oid, byte[] response)
	{
		return Sequence([0x0A, 0x01, 0x00], Tlv(0xA0, Sequence(Oid(oid), Tlv(0x04, response))));
	}

	public static byte[] ResponderByName(byte[] name)
	{
		return Tlv(0xA1, name);
	}

	public static byte[] ResponderByKey(byte[] hash)
	{
		return Tlv(0xA2, Tlv(0x04, hash));
	}

	public static byte[] ResponderByKey(Certificate certificate)
	{
		return ResponderByKey(SHA1.HashData(certificate.PublicKeyInfo.PublicKey.Span));
	}

	public static byte[] CertificateIdOf(Certificate certificate, Certificate issuer)
	{
		return CertificateIdOf(certificate, certificate.Issuer.Span, issuer.PublicKeyInfo.PublicKey.Span);
	}

	// A CertID with SHA-1, over the given name and key.
	public static byte[] CertificateIdOf(Certificate certificate, ReadOnlySpan<byte> issuerName, ReadOnlySpan<byte> issuerKey)
	{
		return Sequence(
			Sequence(Oid(Sha1Oid), [0x05, 0x00]),
			Tlv(0x04, SHA1.HashData(issuerName)),
			Tlv(0x04, SHA1.HashData(issuerKey)),
			Tlv(0x02, certificate.SerialNumber.ToArray()));
	}

	public static byte[] Sha256CertificateIdOf(Certificate certificate, Certificate issuer)
	{
		return Sequence(
			Sequence(Oid(Sha256Oid), [0x05, 0x00]),
			Tlv(0x04, SHA256.HashData(certificate.Issuer.Span)),
			Tlv(0x04, SHA256.HashData(issuer.PublicKeyInfo.PublicKey.Span)),
			Tlv(0x02, certificate.SerialNumber.ToArray()));
	}

	// The nonce extension: extnValue holds the DER of an OCTET STRING (RFC 9654).
	public static byte[] Nonce(byte[] nonce)
	{
		return Extension(NonceOid, Tlv(0x04, nonce));
	}
}
