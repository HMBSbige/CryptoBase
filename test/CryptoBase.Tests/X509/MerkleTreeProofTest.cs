using CryptoBase.X509;
using System.Formats.Asn1;
using System.Security.Cryptography;
using static CryptoBase.Tests.TestUtils;
using static CryptoBase.Tests.X509.TestMerkleTreeLog;
using static CryptoBase.Tests.X509.TestMerkleTreeProof;
using static CryptoBase.Tests.X509.X509TestUtils;

namespace CryptoBase.Tests.X509;

// The MTCProof of draft-ietf-plants-merkle-tree-certs-09, Sec. 6.2, and the hash of the MTCLogEntry, Sec. 5.2.1, of the certificate that has it.
// The encodings are written here as the structures of the draft have them.
internal sealed class MerkleTreeProofTest
{
	// Three MTCLogEntryExtensions, of which the last has data; their types ascend from 0, and only as big-endian integers.
	private const string LogEntryExtensions = "00000000" + "00FF0000" + "01000003010203";

	// Three Cosignatures, whose IDs ascend by length before they do byte by byte, as unsigned bytes: the first without a signature, and the second with an ID that is no trust anchor ID.
	private const string CosignatureList = "01010000" + "01800001AA" + "0200000002BBCC";

	// The interval ends before it starts, which is for the evaluation of the proof to refuse, not for its decoding.
	[Test]
	public async Task ReadsTheFields()
	{
		string hashes = Convert.ToHexString(CreateDeterministicSource(64));
		byte[] encoded = Convert.FromHexString("000F" + LogEntryExtensions + "FF0102030405" + "000102030405" + "0040" + hashes + "000010" + CosignatureList);

		MerkleTreeProof proof = MerkleTreeProof.Read(encoded);

		using (Assert.Multiple())
		{
			await Assert.That(proof.Start).IsEqualTo(0xFF0102030405UL);
			await Assert.That(proof.End).IsEqualTo(0x0102030405UL);
			await Assert.That(Convert.ToHexString(proof.InclusionProof.Span)).IsEqualTo(hashes);
			await Assert.That(encoded.AsSpan().Overlaps(proof.InclusionProof.Span)).IsTrue();
			await Assert.That(proof.Cosignatures.Select(static cosignature => (Convert.ToHexString(cosignature.CosignerId.Span), Convert.ToHexString(cosignature.Signature.Span)))).IsEquivalentTo([("01", ""), ("80", "AA"), ("0000", "BBCC")], CollectionOrdering.Matching);
		}
	}

	// The vectors as long as their lengths allow: one extension in 2^16-1 bytes, an inclusion proof of as many, and 255 cosignatures of 255 bytes of ID and 2^16-1 of signature, which take 2^24-1.
	[Test]
	public async Task ReadsTheLongestVectors()
	{
		const int cosignatureLength = 1 + 255 + 2 + 65535;
		byte[] cosignatures = new byte[255 * cosignatureLength];

		for (int i = 0; i < 255; ++i)
		{
			Span<byte> cosignature = cosignatures.AsSpan(i * cosignatureLength);
			cosignature[0] = 255;
			cosignature[255] = (byte)i;
			cosignature.Slice(256, 2).Fill(0xFF);
		}

		MerkleTreeProof proof = MerkleTreeProof.Read(Encode([0xFF, 0xFF, .. Vector(2, new byte[65531])], cosignatures, new byte[65535]));

		using (Assert.Multiple())
		{
			await Assert.That(proof.InclusionProof.Length).IsEqualTo(65535);
			await Assert.That(proof.Cosignatures.Count()).IsEqualTo(255);
			await Assert.That(proof.Cosignatures).All(static cosignature => cosignature is { CosignerId.Length: 255, Signature.Length: 65535 });
		}
	}

	// Of a proof with a byte after it, only the proof decodes, and of the vectors in it only those that end with an element, whatever follows them.
	[Test]
	public async Task RefusesWhatIsCutShortOrHasMore()
	{
		byte[] extensions = Convert.FromHexString(LogEntryExtensions);
		byte[] cosignatures = Convert.FromHexString(CosignatureList);
		byte[] proof = Encode(extensions, cosignatures, new byte[32]);

		using (Assert.Multiple())
		{
			await Assert.That(DecodableLengths([.. proof, 0], static cut => cut)).IsEquivalentTo([proof.Length]);
			await Assert.That(DecodableLengths(extensions, cut => Encode(cut, cosignatures))).IsEquivalentTo([0, 4, 8, 15]);
			await Assert.That(DecodableLengths(cosignatures, cut => Encode(extensions, cut))).IsEquivalentTo([0, 4, 9, 16]);
		}
	}

	[Test]
	[Arguments("an extension type twice", "00050000" + "00050000", "")]
	[Arguments("extension types that descend", "00050000" + "00040000", "")]
	[Arguments("an empty cosigner ID", "", "000000")]
	[Arguments("an empty cosigner ID after another", "", "01050000" + "000000")]
	[Arguments("a cosigner ID twice", "", "01050000" + "01050000")]
	[Arguments("a cosigner ID after a longer one", "", "0201010000" + "01020000")]
	[Arguments("cosigner IDs of one length that descend", "", "0201020000" + "0201010000")]
	public async Task RefusesElementsOutOfOrder(string @case, string extensions, string cosignatures)
	{
		await Assert.That(() => MerkleTreeProof.Read(Encode(Convert.FromHexString(extensions), Convert.FromHexString(cosignatures)))).ThrowsExactly<AsnContentException>().Because(@case);
	}

	public static IEnumerable<Func<(string Case, CertificateParts Parts, string Extensions)>> Certificates()
	{
		byte[] names = Extensions(Extension("2.5.29.17", GeneralNames(DnsName("example.com"))));

		yield return static () => ("version 3 without extensions", new CertificateParts(), "");
		yield return () => ("version 3 with extensions", new CertificateParts { AfterSubjectPublicKeyInfo = [names] }, "");
		yield return static () => ("version 1", new CertificateParts { Version = null }, "");
		yield return () => ("unique identifiers", new CertificateParts { AfterSubjectPublicKeyInfo = [Tlv(0x81, [0x00, 0xA5]), Tlv(0x82, [0x04, 0xB0]), names] }, "");
		yield return () => ("extensions in the proof", new CertificateParts { AfterSubjectPublicKeyInfo = [names] }, LogEntryExtensions);
		yield return static () => ("a GeneralizedTime that the package itself would write as a UTCTime", new CertificateParts { Validity = Sequence(Time(DateTimeOffset.UnixEpoch, generalized: true), Time(DateTimeOffset.UnixEpoch.AddDays(1), generalized: true)) }, "");
	}

	[Test]
	[MethodDataSource(nameof(Certificates))]
	public async Task HashesTheLogEntryOfACertificate(string @case, CertificateParts parts, string extensions)
	{
		byte[] logEntryExtensions = Convert.FromHexString(extensions);

		await Assert.That(HashEntry(parts, logEntryExtensions)).IsEqualTo(Convert.ToHexString(SHA256.HashData([0x00, .. LogEntry(parts, logEntryExtensions)]))).Because(@case);
	}

	[Test]
	public async Task HashingTheLogEntryAllocatesNothingBeyondSha256()
	{
		CertificateParts parts = new();
		byte[] extensions = Convert.FromHexString(LogEntryExtensions);
		Certificate certificate = CreateCertificate(parts, extensions);
		MerkleTreeProof proof = MerkleTreeProof.Read(certificate.Signature);
		long hashing = MeasureSha256Allocation(parts.SubjectPublicKeyInfo) + MeasureSha256Allocation([0x00, .. LogEntry(parts, extensions)]);

		Span<byte> hash = stackalloc byte[SHA256.HashSizeInBytes];
		bool valid = proof.TryHashEntry(certificate, hash);
		long before = GC.GetAllocatedBytesForCurrentThread();
		valid &= proof.TryHashEntry(certificate, hash);
		long allocated = GC.GetAllocatedBytesForCurrentThread() - before;

		await Assert.That(valid).IsTrue();
		await Assert.That(allocated).IsEqualTo(hashing);
	}

	// Sec. 5.2.1: an entry, which is all that LogEntry writes, has at most 2^16-1 bytes; the 0x00 before it belongs to its hash.
	[Test]
	public async Task HashesNoLogEntryLongerThanTheLimit()
	{
		byte[] logEntryExtensions = Convert.FromHexString(LogEntryExtensions);
		CertificateParts longest = PaddedTo(65535);
		CertificateParts longer = PaddedTo(65536);

		using (Assert.Multiple())
		{
			await Assert.That(LogEntry(longest, logEntryExtensions).Length).IsEqualTo(65535);
			await Assert.That(HashEntry(longest, logEntryExtensions)).IsEqualTo(Convert.ToHexString(SHA256.HashData([0x00, .. LogEntry(longest, logEntryExtensions)])));
			await Assert.That(LogEntry(longer, logEntryExtensions).Length).IsEqualTo(65536);
			await Assert.That(HashEntry(longer, logEntryExtensions)).IsNull();
		}

		// The DER lengths around the padding take as many bytes for 60000 as for what either entry needs, so what is missing is padding alone.
		CertificateParts PaddedTo(int length)
		{
			return Padded(60000 + length - LogEntry(Padded(60000), logEntryExtensions).Length);
		}

		static CertificateParts Padded(int padding)
		{
			return new CertificateParts { AfterSubjectPublicKeyInfo = [Tlv(0x81, [0x00, 0xA5]), Extensions(Extension("1.3.6.1.4.1.99999.1", new byte[padding]))] };
		}
	}

	// The hash that the proof in a certificate of the parts gives for its log entry, or null for an entry that is too long.
	private static string? HashEntry(CertificateParts parts, byte[] extensions)
	{
		Certificate certificate = CreateCertificate(parts, extensions);
		Span<byte> hash = stackalloc byte[SHA256.HashSizeInBytes];
		return MerkleTreeProof.Read(certificate.Signature).TryHashEntry(certificate, hash) ? Convert.ToHexString(hash) : null;
	}

	private static Certificate CreateCertificate(CertificateParts parts, byte[] extensions)
	{
		byte[] mtcProof = Sequence(Oid(MtcProofOid));
		return Certificate.Decode((parts with { SerialNumber = [0x02, 0x07, 0x01, 0, 0, 0, 0, 0, 0x2A], InnerSignature = mtcProof, OuterSignature = mtcProof, SignatureValue = Tlv(0x03, [0x00], Encode(extensions, [])) }).Encode());
	}

	// The lengths of the starts of source with which what encode makes of them decodes.
	private static IEnumerable<int> DecodableLengths(byte[] source, Func<byte[], byte[]> encode)
	{
		return Enumerable.Range(0, source.Length + 1).Where(length => Decodes(encode(source[..length])));
	}

	private static bool Decodes(byte[] encoded)
	{
		try
		{
			MerkleTreeProof.Read(encoded);
			return true;
		}
		catch (AsnContentException)
		{
			return false;
		}
	}

	// An MTCProof of the subtree [0, 1), with the contents of its vectors.
	private static byte[] Encode(byte[] extensions, byte[] cosignatures, byte[]? inclusionProof = null)
	{
		return [.. Vector(2, extensions), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, .. Vector(2, inclusionProof ?? []), .. Vector(3, cosignatures)];
	}
}
