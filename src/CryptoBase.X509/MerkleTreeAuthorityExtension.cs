namespace CryptoBase.X509;

// The value of the extension id-pe-mtcCertificationAuthority-SHA256 (draft-ietf-plants-merkle-tree-certs-09, Sec. 5.5):
// MTCCertificationAuthority ::= SEQUENCE { sigAlg AlgorithmIdentifier, minSerial INTEGER (mtcMinSerial..mtcMaxSerial), maxSerial INTEGER (mtcMinSerial..mtcMaxSerial) }.
internal sealed class MerkleTreeAuthorityExtension(AlgorithmIdentifier signatureAlgorithm, ulong minSerial, ulong maxSerial)
{
	// The algorithm with which the CA signs subtrees.
	public AlgorithmIdentifier SignatureAlgorithm { get; } = signatureAlgorithm;

	// The least and the greatest serial number that the CA may use.
	// The draft bounds each of them but does not relate them, so the least may be above the greatest, and the CA may then use none.
	public ulong MinSerial { get; } = minSerial;

	public ulong MaxSerial { get; } = maxSerial;

	public static MerkleTreeAuthorityExtension Read(ReadOnlyMemory<byte> value)
	{
		DerReader sequence = DerReader.ReadSoleSequence(value);
		AlgorithmIdentifier signatureAlgorithm = AlgorithmIdentifier.Read(ref sequence);
		ulong minSerial = ReadSerialNumber(ref sequence);
		ulong maxSerial = ReadSerialNumber(ref sequence);
		sequence.ThrowIfNotEmpty();

		return new MerkleTreeAuthorityExtension(signatureAlgorithm, minSerial, maxSerial);
	}

	public CertificateExtension Encode()
	{
		AsnWriter writer = new(AsnEncodingRules.DER);

		using (writer.PushSequence())
		{
			writer.WriteEncodedValue(SignatureAlgorithm.Encoded.Span);
			writer.WriteInteger(MinSerial);
			writer.WriteInteger(MaxSerial);
		}

		return CertificateExtension.Create(CertificateExtension.MerkleTreeAuthority, true, writer);
	}

	// INTEGER (mtcMinSerial..mtcMaxSerial).
	private static ulong ReadSerialNumber(ref DerReader reader)
	{
		return MerkleTreeAuthority.TryReadSerialNumber(reader.ReadIntegerBytes().Span, out ulong serialNumber) ? serialNumber : throw new AsnContentException("The minSerial or the maxSerial is not from 2^48 to 2^64-1.");
	}
}
