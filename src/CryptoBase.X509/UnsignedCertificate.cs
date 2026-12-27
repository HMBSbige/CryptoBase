namespace CryptoBase.X509;

// Makes a certificate that nothing signed (RFC 9925).
// A trust anchor that has no certificate is carried in one, as the name and the key of an issuer are read from a certificate.
internal static class UnsignedCertificate
{
	// AlgorithmIdentifier { id-alg-unsigned }, 1.3.6.1.5.5.7.6.36, without parameters.
	private static ReadOnlySpan<byte> SignatureAlgorithm => [0x30, 0x0A, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x24];

	// The version is 3, or 1 without extensions (RFC 5280, Sec. 4.1.2.1), the issuer is the subject, and the certificate never expires (Sec. 4.1.2.5).
	public static Certificate Create(ReadOnlySpan<byte> subject, SubjectPublicKeyInfo publicKeyInfo, CertificateExtension[] extensions)
	{
		AsnWriter writer = new(AsnEncodingRules.DER);

		using (writer.PushSequence())
		{
			using (writer.PushSequence())
			{
				if (extensions.Length > 0)
				{
					using (writer.PushSequence(Certificate.VersionTag))
					{
						writer.WriteInteger(2);
					}
				}

				writer.WriteInteger(1);
				writer.WriteEncodedValue(SignatureAlgorithm);
				writer.WriteEncodedValue(subject);

				using (writer.PushSequence())
				{
					writer.WriteUtcTime(DateTimeOffset.UnixEpoch);
					writer.WriteGeneralizedTime(DateTimeOffset.MaxValue, omitFractionalSeconds: true);
				}

				writer.WriteEncodedValue(subject);
				writer.WriteEncodedValue(publicKeyInfo.Encoded.Span);

				if (extensions.Length > 0)
				{
					using (writer.PushSequence(Certificate.ExtensionsTag))
					{
						CertificateExtension.WriteList(writer, extensions);
					}
				}
			}

			writer.WriteEncodedValue(SignatureAlgorithm);
			writer.WriteBitString([]);
		}

		return Certificate.Read(writer.Encode());
	}
}
