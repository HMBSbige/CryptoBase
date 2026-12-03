namespace CryptoBase.EllipticCurves;

// ECPrivateKey (RFC 5915, Sec. 3): SEQUENCE { version INTEGER (1), privateKey OCTET STRING, parameters [0] ECParameters OPTIONAL, publicKey [1] BIT STRING OPTIONAL }.
internal static class ECPrivateKeyDer
{
	private static readonly Asn1Tag ParametersTag = new(TagClass.ContextSpecific, 0, true);
	private static readonly Asn1Tag PublicKeyTag = new(TagClass.ContextSpecific, 1, true);

	// The ECPrivateKey that fills source, in DER: privateKey is the contents of the OCTET STRING, parameters the one value in [0], and publicKey the BIT STRING in [1], which must have no unused bits and not be empty.
	// An absent part is empty; the results are slices of source.
	internal static bool TryRead(ReadOnlySpan<byte> source, out ReadOnlySpan<byte> privateKey, out ReadOnlySpan<byte> parameters, out ReadOnlySpan<byte> publicKey)
	{
		privateKey = default;
		parameters = default;
		publicKey = default;

		try
		{
			ValueAsnReader reader = new(source, AsnEncodingRules.DER);
			ValueAsnReader contents = reader.ReadSequence();

			if (reader.HasData || !contents.TryReadInt32(out int version) || version is not 1 || !contents.TryReadPrimitiveOctetString(out privateKey))
			{
				return false;
			}

			if (contents.PeekTagIs(ParametersTag))
			{
				ValueAsnReader explicitParameters = contents.ReadSequence(ParametersTag);
				parameters = explicitParameters.ReadEncodedValue();

				if (explicitParameters.HasData)
				{
					return false;
				}
			}

			if (contents.PeekTagIs(PublicKeyTag))
			{
				ValueAsnReader explicitPublicKey = contents.ReadSequence(PublicKeyTag);

				if (!explicitPublicKey.TryReadPrimitiveBitString(out int unusedBits, out publicKey) || unusedBits is not 0 || publicKey.IsEmpty || explicitPublicKey.HasData)
				{
					return false;
				}
			}

			return !contents.HasData;
		}
		catch (AsnContentException)
		{
			return false;
		}
	}
}
