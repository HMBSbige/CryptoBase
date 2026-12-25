using CryptoBase.Hashes;
using CryptoBase.Hashes.Sha2;
using System.Buffers;
using System.Collections.Immutable;

namespace CryptoBase.X509;

/// <summary>
/// Represents a signed certificate timestamp of Certificate Transparency (RFC 6962, Sec. 3.2), with which a log promises to include a certificate.
/// </summary>
/// <remarks>
/// <para>
/// A certificate embeds a list of them in the extension <see cref="CertificateExtension.SignedCertificateTimestamps" />, which <see cref="Certificate.GetSignedCertificateTimestamps" /> decodes;
/// a TLS server sends the same list in its signed_certificate_timestamp extension, which <see cref="DecodeList" /> decodes, and an OCSP response holds it in an extension of its own, which <see cref="DecodeExtension" /> decodes.
/// </para>
/// <para>
/// The validators of the package do not read the timestamps: which logs to trust and how many timestamps to require are for the caller,
/// who finds the key of the log that <see cref="LogId" /> names and verifies the signature with <see cref="VerifyPrecertificateSignature" />, for a timestamp that a certificate embeds, or <see cref="VerifySignature" />.
/// Unverified, the members still tell what a log would have to have signed, as a revocation filter that covers the certificates of a log up to a time needs.
/// </para>
/// </remarks>
public sealed class SignedCertificateTimestamp
{
	private const int LogIdLength = 32;

	// LogEntryType (RFC 6962, Sec. 3.1).
	private const ushort X509Entry = 0;
	private const ushort PrecertEntry = 1;

	// SignatureAndHashAlgorithm (RFC 5246, Sec. 7.4.1.4.1), the hash before the signature: sha256, sha384 and sha512 with ecdsa, and sha256 with rsa.
	private const ushort EcdsaSha256 = 0x0403;
	private const ushort EcdsaSha384 = 0x0503;
	private const ushort EcdsaSha512 = 0x0603;
	private const ushort RsaPkcs1Sha256 = 0x0401;

	private readonly ushort _algorithm;

	private SignedCertificateTimestamp(ReadOnlyMemory<byte> logId, DateTimeOffset timestamp, ReadOnlyMemory<byte> extensions, ushort algorithm, ReadOnlyMemory<byte> signature)
	{
		LogId = logId;
		Timestamp = timestamp;
		Extensions = extensions;
		_algorithm = algorithm;
		Signature = signature;
	}

	/// <summary>
	/// Gets the identifier of the log, the SHA-256 hash of its public key, 32 bytes.
	/// </summary>
	public ReadOnlyMemory<byte> LogId { get; }

	/// <summary>
	/// Gets the time at which the log signed the timestamp, in UTC, to the millisecond.
	/// </summary>
	public DateTimeOffset Timestamp { get; }

	/// <summary>
	/// Gets the CtExtensions of the timestamp, which the signature covers, or empty for none; RFC 6962 defines none.
	/// </summary>
	public ReadOnlyMemory<byte> Extensions { get; }

	/// <summary>
	/// Gets the signature of the log, for ECDSA a DER-encoded ECDSA-Sig-Value.
	/// </summary>
	public ReadOnlyMemory<byte> Signature { get; }

	/// <summary>
	/// Decodes a SignedCertificateTimestampList (RFC 6962, Sec. 3.3), as a TLS extension carries it, without the OCTET STRING in which an extension of a certificate or of an OCSP response wraps it.
	/// </summary>
	/// <remarks>
	/// The list must hold at least one timestamp, and each of version 1 must hold its fields and nothing else.
	/// A timestamp of another version, whose fields the package does not know, is left out.
	/// </remarks>
	/// <param name="source">The list in its TLS encoding, with nothing after it.</param>
	/// <returns>The timestamps of version 1, whose members are slices of a copy of <paramref name="source" />, in the order of the encoding.</returns>
	/// <exception cref="ArgumentException"><paramref name="source" /> is not a SignedCertificateTimestampList.</exception>
	public static IReadOnlyList<SignedCertificateTimestamp> DecodeList(ReadOnlySpan<byte> source)
	{
		// The length of the list before the copy, so that a source of any length is not copied.
		if (source.Length < sizeof(ushort) || BinaryPrimitives.ReadUInt16BigEndian(source) != source.Length - sizeof(ushort))
		{
			throw new ArgumentException("The list of signed certificate timestamps is invalid.", nameof(source));
		}

		try
		{
			return ReadList(source.ToArray());
		}
		catch (AsnContentException e)
		{
			throw new ArgumentException("The list of signed certificate timestamps is invalid.", nameof(source), e);
		}
	}

	/// <summary>
	/// Decodes the value of an extension that holds a SignedCertificateTimestampList in an OCTET STRING (RFC 6962, Sec. 3.3): that of a single response of an OCSP response, 1.3.6.1.4.1.11129.2.4.5, or of a certificate, <see cref="CertificateExtension.SignedCertificateTimestamps" />.
	/// </summary>
	/// <remarks>The list is decoded as <see cref="DecodeList" /> decodes it.</remarks>
	/// <param name="value">The DER-encoded value of the extension, such as <see cref="CertificateExtension.Value" />, with nothing after it.</param>
	/// <returns>The timestamps of version 1, whose members are slices of a copy of <paramref name="value" />, in the order of the encoding.</returns>
	/// <exception cref="ArgumentException"><paramref name="value" /> is not such a value.</exception>
	public static IReadOnlyList<SignedCertificateTimestamp> DecodeExtension(ReadOnlySpan<byte> value)
	{
		// The longest value: the DER header of an OCTET STRING of 65537 bytes, 5 bytes, before the 2 bytes of the length of the list and its contents, so that a longer value is not copied.
		if (value.Length > 5 + sizeof(ushort) + ushort.MaxValue)
		{
			throw new ArgumentException("The extension of signed certificate timestamps is invalid.", nameof(value));
		}

		try
		{
			return ReadExtension(value.ToArray());
		}
		catch (AsnContentException e)
		{
			throw new ArgumentException("The extension of signed certificate timestamps is invalid.", nameof(value), e);
		}
	}

	/// <summary>
	/// Gets the signature algorithm of <see cref="Signature" />, if it is one that RFC 6962, Sec. 2.1.4, allows a log.
	/// </summary>
	/// <remarks>RFC 6962 ties the ECDSA of a log to P-256 but not to a hash, so ECDSA with SHA-256, SHA-384 or SHA-512 is named; RSA is with SHA-256 alone.</remarks>
	/// <param name="algorithm">When the method returns <see langword="true" />, <see cref="SignatureAlgorithm.EcdsaSha256" />, <see cref="SignatureAlgorithm.EcdsaSha384" /> or <see cref="SignatureAlgorithm.EcdsaSha512" />, for a key on P-256, or <see cref="SignatureAlgorithm.RsaPkcs1Sha256" />.</param>
	/// <returns><see langword="true" /> if the timestamp names one of these algorithms; otherwise, <see langword="false" />.</returns>
	public bool TryGetSignatureAlgorithm(out SignatureAlgorithm algorithm)
	{
		algorithm = _algorithm switch
		{
			EcdsaSha256 => SignatureAlgorithm.EcdsaSha256,
			EcdsaSha384 => SignatureAlgorithm.EcdsaSha384,
			EcdsaSha512 => SignatureAlgorithm.EcdsaSha512,
			RsaPkcs1Sha256 => SignatureAlgorithm.RsaPkcs1Sha256,
			_ => default
		};

		return algorithm is not default(SignatureAlgorithm);
	}

	/// <summary>
	/// Verifies the signature of the log over a certificate that it was given as it is (RFC 6962, Sec. 3.2, an x509_entry), as for a timestamp that a TLS extension or an OCSP response may deliver.
	/// </summary>
	/// <remarks>
	/// The method verifies the signature alone: that <paramref name="logKey" /> is the key of a log that the caller trusts, the one that <see cref="LogId" /> names, and what <see cref="Timestamp" /> means to it are for the caller.
	/// A timestamp that a certificate embeds is not of such an entry, and one that a TLS extension or an OCSP response delivers may not be, if the CA gave the log the precertificate; a timestamp does not tell which, so for one delivered, <see cref="VerifyPrecertificateSignature" /> is tried as well.
	/// </remarks>
	/// <param name="logKey">The public key of the log.</param>
	/// <param name="certificate">The certificate that the timestamp is for.</param>
	/// <returns><see langword="true" /> if <see cref="TryGetSignatureAlgorithm" /> names an algorithm that <paramref name="logKey" /> supports and the signature verifies; otherwise, <see langword="false" />.</returns>
	/// <exception cref="ArgumentNullException"><paramref name="logKey" /> or <paramref name="certificate" /> is <see langword="null" />.</exception>
	/// <exception cref="ObjectDisposedException"><paramref name="logKey" /> has been disposed.</exception>
	public bool VerifySignature(ISignatureKey logKey, Certificate certificate)
	{
		ArgumentNullException.ThrowIfNull(logKey);
		ArgumentNullException.ThrowIfNull(certificate);

		return CanVerify(logKey, out SignatureAlgorithm algorithm) && Verify(logKey, algorithm, X509Entry, default, certificate.Encoded.Span);
	}

	/// <summary>
	/// Verifies the signature of the log over the precertificate of a certificate (RFC 6962, Sec. 3.2, a precert_entry), as for a timestamp that the certificate embeds, or one that a TLS extension or an OCSP response delivers for a precertificate that the CA gave the log.
	/// </summary>
	/// <remarks>
	/// <para>
	/// The log signed the TBSCertificate of the precertificate without its poison extension, which is that of <paramref name="certificate" /> without the extension <see cref="CertificateExtension.SignedCertificateTimestamps" />, and the SHA-256 hash of the key of the issuer.
	/// For a precertificate that a Precertificate Signing Certificate issued, the log signed the same, the issuer of <paramref name="certificate" /> in its place (RFC 6962, Sec. 3.2), so the caller gives nothing else.
	/// </para>
	/// <para>
	/// The method verifies the signature alone, as <see cref="VerifySignature" /> does, and takes <paramref name="issuerKey" /> as the key of the issuer, which the validation of the path establishes: the key of the next certificate of the path or of its trust anchor.
	/// </para>
	/// </remarks>
	/// <param name="logKey">The public key of the log.</param>
	/// <param name="certificate">The certificate that the timestamp is for, such as the one that embeds it.</param>
	/// <param name="issuerKey">The key of the issuer of <paramref name="certificate" />, such as <see cref="Certificate.PublicKeyInfo" /> of the issuer's certificate.</param>
	/// <returns><see langword="true" /> if <see cref="TryGetSignatureAlgorithm" /> names an algorithm that <paramref name="logKey" /> supports and the signature verifies; otherwise, <see langword="false" />.</returns>
	/// <exception cref="ArgumentNullException"><paramref name="logKey" />, <paramref name="certificate" /> or <paramref name="issuerKey" /> is <see langword="null" />.</exception>
	/// <exception cref="ObjectDisposedException"><paramref name="logKey" /> has been disposed.</exception>
	public bool VerifyPrecertificateSignature(ISignatureKey logKey, Certificate certificate, SubjectPublicKeyInfo issuerKey)
	{
		ArgumentNullException.ThrowIfNull(logKey);
		ArgumentNullException.ThrowIfNull(certificate);
		ArgumentNullException.ThrowIfNull(issuerKey);

		// Before the TBSCertificate is encoded again.
		if (!CanVerify(logKey, out SignatureAlgorithm algorithm))
		{
			return false;
		}

		Span<byte> issuerKeyHash = stackalloc byte[SHA256.HashSizeInBytes];
		PreferredHash.HashData<Sha256Core>(issuerKey.Encoded.Span, issuerKeyHash);
		AsnWriter? withoutTimestamps = WithoutTimestamps(certificate);
		return Verify(logKey, algorithm, PrecertEntry, issuerKeyHash, withoutTimestamps is null ? certificate.TbsCertificate.Span : default, withoutTimestamps);
	}

	// Whether the timestamp names an algorithm that the key of the log supports.
	private bool CanVerify(ISignatureKey logKey, out SignatureAlgorithm algorithm)
	{
		return TryGetSignatureAlgorithm(out algorithm) && logKey.Supports(algorithm);
	}

	// The signature over the structure of RFC 6962, Sec. 3.2:
	// digitally-signed struct { Version sct_version; SignatureType signature_type = certificate_timestamp; uint64 timestamp; LogEntryType entry_type; select (entry_type) { … } signed_entry; CtExtensions extensions; },
	// whose signed_entry is an ASN.1Cert, opaque<1..2^24-1>, for an x509_entry, and for a precert_entry the hash of the issuer's key before a TBSCertificate, opaque<1..2^24-1>.
	// Its first two bytes are v1 and certificate_timestamp, both 0.
	// The signed entry is entry, or what entryWriter encodes, written in place.
	private bool Verify(ISignatureKey logKey, SignatureAlgorithm algorithm, ushort entryType, ReadOnlySpan<byte> issuerKeyHash, ReadOnlySpan<byte> entry, AsnWriter? entryWriter = null)
	{
		int entryLength = entryWriter?.GetEncodedLength() ?? entry.Length;

		if (entryLength > 0xFFFFFF)
		{
			return false;
		}

		ReadOnlySpan<byte> extensions = Extensions.Span;
		int length = 2 + sizeof(ulong) + sizeof(ushort) + issuerKeyHash.Length + 3 + entryLength + sizeof(ushort) + extensions.Length;
		byte[] rented = ArrayPool<byte>.Shared.Rent(length);

		try
		{
			Span<byte> data = rented.AsSpan(0, length);
			data[..2].Clear();
			Span<byte> remaining = data.Slice(2);
			BinaryPrimitives.WriteUInt64BigEndian(remaining, (ulong)Timestamp.ToUnixTimeMilliseconds());
			BinaryPrimitives.WriteUInt16BigEndian(remaining.Slice(sizeof(ulong)), entryType);
			remaining = remaining.Slice(sizeof(ulong) + sizeof(ushort));
			issuerKeyHash.CopyTo(remaining);
			remaining = remaining.Slice(issuerKeyHash.Length);
			remaining[0] = (byte)(entryLength >> 16);
			BinaryPrimitives.WriteUInt16BigEndian(remaining.Slice(1), (ushort)entryLength);

			if (entryWriter is null)
			{
				entry.CopyTo(remaining.Slice(3));
			}
			else
			{
				entryWriter.Encode(remaining.Slice(3));
			}

			remaining = remaining.Slice(3 + entryLength);
			BinaryPrimitives.WriteUInt16BigEndian(remaining, (ushort)extensions.Length);
			extensions.CopyTo(remaining.Slice(sizeof(ushort)));
			return logKey.Verify(algorithm, data, Signature.Span);
		}
		finally
		{
			ArrayPool<byte>.Shared.Return(rented);
		}
	}

	// The TBSCertificate of the precertificate, if the certificate has the extension that holds its timestamps: that of the certificate without it, and without the extensions field if no other extension is left; null otherwise, as it is then that of the certificate.
	// The decoding of the certificate keeps the extensions in order and each identifier once, so the extension is skipped by its index.
	private static AsnWriter? WithoutTimestamps(Certificate certificate)
	{
		IReadOnlyList<CertificateExtension> extensions = certificate.Extensions;
		int index = 0;

		while (index < extensions.Count && extensions[index].Oid is not CertificateExtension.SignedCertificateTimestamps)
		{
			++index;
		}

		if (index == extensions.Count)
		{
			return null;
		}

		DerReader tbs = DerReader.ReadSoleSequence(certificate.TbsCertificate);
		AsnWriter writer = new(AsnEncodingRules.DER);

		using (writer.PushSequence())
		{
			while (!tbs.PeekTagIs(Certificate.ExtensionsTag))
			{
				writer.WriteEncodedValue(tbs.ReadEncodedValue().Span);
			}

			if (extensions.Count > 1)
			{
				DerReader encoded = tbs.ReadExplicit(Certificate.ExtensionsTag).ReadSequence();

				using (writer.PushSequence(Certificate.ExtensionsTag))
				using (writer.PushSequence())
				{
					for (int i = 0; encoded.HasData; ++i)
					{
						ReadOnlyMemory<byte> extension = encoded.ReadEncodedValue();

						if (i != index)
						{
							writer.WriteEncodedValue(extension.Span);
						}
					}
				}
			}
		}

		return writer;
	}

	// The value of the extension of a certificate: the list in an OCTET STRING.
	internal static IReadOnlyList<SignedCertificateTimestamp> ReadExtension(ReadOnlyMemory<byte> value)
	{
		DerReader reader = new(value);
		ReadOnlyMemory<byte> list = reader.ReadOctetString();
		reader.ThrowIfNotEmpty();
		return ReadList(list);
	}

	// struct { SerializedSCT sct_list<1..2^16-1>; } SignedCertificateTimestampList, and opaque SerializedSCT<1..2^16-1>.
	private static IReadOnlyList<SignedCertificateTimestamp> ReadList(ReadOnlyMemory<byte> source)
	{
		ReadOnlyMemory<byte> list = ReadVector(ref source);

		if (!source.IsEmpty || list.IsEmpty)
		{
			throw new AsnContentException();
		}

		ImmutableArray<SignedCertificateTimestamp>.Builder timestamps = ImmutableArray.CreateBuilder<SignedCertificateTimestamp>();

		while (!list.IsEmpty)
		{
			ReadOnlyMemory<byte> serialized = ReadVector(ref list);

			if (serialized.IsEmpty)
			{
				throw new AsnContentException();
			}

			if (serialized.Span[0] is 0)
			{
				timestamps.Add(Read(serialized.Slice(1)));
			}
		}

		return timestamps.DrainToImmutable();
	}

	// struct { Version sct_version; LogID id; uint64 timestamp; CtExtensions extensions; digitally-signed struct { … }; } SignedCertificateTimestamp, after the version.
	// CtExtensions is opaque<0..2^16-1>, and the signature a SignatureAndHashAlgorithm before opaque<0..2^16-1> (RFC 5246, Sec. 4.7).
	private static SignedCertificateTimestamp Read(ReadOnlyMemory<byte> source)
	{
		if (source.Length < LogIdLength + sizeof(ulong))
		{
			throw new AsnContentException();
		}

		ReadOnlyMemory<byte> logId = source.Slice(0, LogIdLength);
		ulong milliseconds = BinaryPrimitives.ReadUInt64BigEndian(source.Span.Slice(LogIdLength));
		source = source.Slice(LogIdLength + sizeof(ulong));
		ReadOnlyMemory<byte> extensions = ReadVector(ref source);

		if (source.Length < sizeof(ushort))
		{
			throw new AsnContentException();
		}

		ushort algorithm = BinaryPrimitives.ReadUInt16BigEndian(source.Span);
		source = source.Slice(sizeof(ushort));
		ReadOnlyMemory<byte> signature = ReadVector(ref source);

		// A time beyond the year 9999 is no time that a log signed.
		if (!source.IsEmpty || milliseconds > (ulong)DateTimeOffset.MaxValue.ToUnixTimeMilliseconds())
		{
			throw new AsnContentException();
		}

		return new SignedCertificateTimestamp(logId, DateTimeOffset.FromUnixTimeMilliseconds((long)milliseconds), extensions, algorithm, signature);
	}

	// A vector of TLS whose length takes two bytes (RFC 5246, Sec. 4.3), which source then no longer holds.
	private static ReadOnlyMemory<byte> ReadVector(ref ReadOnlyMemory<byte> source)
	{
		if (source.Length < sizeof(ushort))
		{
			throw new AsnContentException();
		}

		int length = BinaryPrimitives.ReadUInt16BigEndian(source.Span);

		if (length > source.Length - sizeof(ushort))
		{
			throw new AsnContentException();
		}

		ReadOnlyMemory<byte> vector = source.Slice(sizeof(ushort), length);
		source = source.Slice(sizeof(ushort) + length);
		return vector;
	}
}
