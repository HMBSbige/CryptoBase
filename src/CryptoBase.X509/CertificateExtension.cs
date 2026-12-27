using System.Collections.Immutable;
using System.Globalization;

namespace CryptoBase.X509;

/// <summary>
/// Represents a certificate extension (RFC 5280, Sec. 4.1.2.9): its identifier, its criticality and its value.
/// </summary>
public sealed class CertificateExtension
{
	/// <summary>
	/// The identifier of the authority key identifier extension (RFC 5280, Sec. 4.2.1.1).
	/// </summary>
	public const string AuthorityKeyIdentifier = "2.5.29.35";

	/// <summary>
	/// The identifier of the subject key identifier extension (RFC 5280, Sec. 4.2.1.2).
	/// </summary>
	public const string SubjectKeyIdentifier = "2.5.29.14";

	/// <summary>
	/// The identifier of the key usage extension (RFC 5280, Sec. 4.2.1.3).
	/// </summary>
	public const string KeyUsage = "2.5.29.15";

	/// <summary>
	/// The identifier of the subject alternative name extension (RFC 5280, Sec. 4.2.1.6).
	/// </summary>
	public const string SubjectAlternativeName = "2.5.29.17";

	/// <summary>
	/// The identifier of the basic constraints extension (RFC 5280, Sec. 4.2.1.9).
	/// </summary>
	public const string BasicConstraints = "2.5.29.19";

	/// <summary>
	/// The identifier of the extended key usage extension (RFC 5280, Sec. 4.2.1.12).
	/// </summary>
	public const string ExtendedKeyUsage = "2.5.29.37";

	/// <summary>
	/// The identifier of the CRL distribution points extension (RFC 5280, Sec. 4.2.1.13).
	/// </summary>
	public const string CrlDistributionPoints = "2.5.29.31";

	/// <summary>
	/// The identifier of the authority information access extension (RFC 5280, Sec. 4.2.2.1).
	/// </summary>
	public const string AuthorityInformationAccess = "1.3.6.1.5.5.7.1.1";

	/// <summary>
	/// The identifier of the extension that embeds the signed certificate timestamps of Certificate Transparency (RFC 6962, Sec. 3.3).
	/// </summary>
	public const string SignedCertificateTimestamps = "1.3.6.1.4.1.11129.2.4.2";

	/// <summary>
	/// The identifier of the extension of the certificate of a Merkle Tree CA whose logs use SHA-256, id-pe-mtcCertificationAuthority-SHA256 (draft-ietf-plants-merkle-tree-certs-09, Sec. 5.5).
	/// </summary>
	/// <remarks>The key of a certificate with the extension signs subtrees of the logs of the CA and no certificate, so the certificate makes a trust anchor only as a <see cref="X509.MerkleTreeAuthority" />.</remarks>
	public const string MerkleTreeAuthority = "1.3.6.1.5.5.7.1.38";

	private static readonly string?[] IdCeIdentifiers = new string?[128];

	/// <summary>
	/// Initializes an extension.
	/// </summary>
	/// <param name="oid">The extension identifier, as a dotted-decimal object identifier.</param>
	/// <param name="critical"><see langword="true" /> if a certificate user that does not recognize the extension must reject the certificate; otherwise, <see langword="false" />.</param>
	/// <param name="value">The contents of extnValue, usually the DER encoding of the extension's ASN.1 type; the instance holds a copy.</param>
	/// <exception cref="ArgumentNullException"><paramref name="oid" /> is <see langword="null" />.</exception>
	/// <exception cref="ArgumentException"><paramref name="oid" /> is not a valid object identifier.</exception>
	public CertificateExtension(string oid, bool critical, ReadOnlySpan<byte> value)
	{
		ArgumentNullException.ThrowIfNull(oid);

		try
		{
			new AsnWriter(AsnEncodingRules.DER).WriteObjectIdentifier(oid);
		}
		catch (ArgumentException e)
		{
			throw new ArgumentException("The object identifier is invalid.", nameof(oid), e);
		}

		Oid = oid;
		Critical = critical;
		Value = value.ToArray();
	}

	private CertificateExtension(string oid, bool critical, ReadOnlyMemory<byte> value)
	{
		Oid = oid;
		Critical = critical;
		Value = value;
	}

	/// <summary>
	/// Gets the extension identifier as a dotted-decimal object identifier.
	/// </summary>
	public string Oid { get; }

	/// <summary>
	/// Gets a value that indicates whether a certificate user that does not recognize the extension must reject the certificate.
	/// </summary>
	public bool Critical { get; }

	/// <summary>
	/// Gets the contents of extnValue.
	/// </summary>
	public ReadOnlyMemory<byte> Value { get; }

	// For an extension we encode ourselves, with a known identifier.
	internal static CertificateExtension Create(string oid, bool critical, AsnWriter value)
	{
		return new CertificateExtension(oid, critical, value.Encode().AsMemory());
	}

	// Extension ::= SEQUENCE { extnID OBJECT IDENTIFIER, critical BOOLEAN DEFAULT FALSE, extnValue OCTET STRING }; DER omits critical when it is FALSE.
	// The value is a slice of the reader's memory.
	internal static CertificateExtension Read(ref DerReader reader)
	{
		DerReader contents = reader.ReadSequence();
		string oid = ReadIdentifier(ref contents);
		bool critical = contents.ReadTrueOrAbsent();
		ReadOnlyMemory<byte> value = contents.ReadOctetString();
		contents.ThrowIfNotEmpty();
		return new CertificateExtension(oid, critical, value);
	}

	// Nearly all extensions are under id-ce (2.5.29), so their identifiers have one string each, kept as they are first read.
	// Threads that race write equal strings.
	private static string ReadIdentifier(ref DerReader reader)
	{
		if (reader.GetRemaining().Span is [0x06, 0x03, 0x55, 0x1D, var last and < 0x80, ..])
		{
			reader.ReadEncodedValue();
			return IdCeIdentifiers[last] ??= string.Create(CultureInfo.InvariantCulture, $"2.5.29.{last}");
		}

		return reader.ReadObjectIdentifier();
	}

	// Extensions ::= SEQUENCE SIZE (1..MAX) OF Extension under an explicit tag, each extnID at most once, as a CRL and an OCSP response hold them.
	// The values are slices of the reader's memory.
	internal static IReadOnlyList<CertificateExtension> ReadList(ref DerReader reader, Asn1Tag tag)
	{
		DerReader wrapper = reader.ReadSequence(tag);
		DerReader sequence = wrapper.ReadSequence();
		wrapper.ThrowIfNotEmpty();
		sequence.ThrowIfEmpty();
		List<CertificateExtension> extensions = [];
		HashSet<string> oids = new(StringComparer.Ordinal);

		while (sequence.HasData)
		{
			CertificateExtension extension = Read(ref sequence);

			if (!oids.Add(extension.Oid))
			{
				throw new AsnContentException($"The extensions include {extension.Oid} more than once.");
			}

			extensions.Add(extension);
		}

		return extensions.ToImmutableArray();
	}

	// SEQUENCE OF Extension, the form of the extensions of a certificate and of the value of an extensionRequest attribute.
	internal static void WriteList(AsnWriter writer, CertificateExtension[] extensions)
	{
		using (writer.PushSequence())
		{
			foreach (CertificateExtension extension in extensions)
			{
				extension.Write(writer);
			}
		}
	}

	internal void Write(AsnWriter writer)
	{
		using (writer.PushSequence())
		{
			writer.WriteObjectIdentifier(Oid);

			if (Critical)
			{
				writer.WriteBoolean(true);
			}

			writer.WriteOctetString(Value.Span);
		}
	}
}
