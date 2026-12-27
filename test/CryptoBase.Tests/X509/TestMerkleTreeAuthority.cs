using CryptoBase.Abstractions.Signatures;
using CryptoBase.Signatures.Ecdsa;
using CryptoBase.Tests.Rsa;
using CryptoBase.Tests.Signatures;
using CryptoBase.X509;
using System.Buffers.Binary;
using System.Formats.Asn1;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using static CryptoBase.Tests.TestUtils;
using static CryptoBase.Tests.X509.TestMerkleTreeProof;
using static CryptoBase.Tests.X509.TestPki;
using static CryptoBase.Tests.X509.X509TestUtils;

namespace CryptoBase.Tests.X509;

// A Merkle Tree CA (draft-ietf-plants-merkle-tree-certs-09, Sec. 5), whose logs are TestMerkleTreeLog; it is a cosigner itself, under its own ID (Sec. 5.4).
// The structures that it hashes, signs and issues are written here as the text of the draft has them, and not by the package.
internal sealed class TestMerkleTreeAuthority(string id = "32473.1", SignatureAlgorithm algorithm = SignatureAlgorithm.EcdsaSha256, ISignatureKey? key = null) : TestMerkleTreeCosigner(id, "CA", algorithm, key)
{
	// The CA as a relying party that has no certificate of it trusts it: by its own signature alone, or with those of cosigners of a number of other operators.
	public MerkleTreeAuthority Trust(int requiredOperators = 0, params TestMerkleTreeCosigner[] cosigners)
	{
		return new MerkleTreeAuthority(Id, PublicKeyInfo, Algorithm, CreatePolicy(requiredOperators, cosigners), OperatorName);
	}

	// The same for a relying party that has a certificate of the CA.
	public MerkleTreeAuthority Trust(Certificate certificate, int requiredOperators = 0, params TestMerkleTreeCosigner[] cosigners)
	{
		return new MerkleTreeAuthority(certificate, CreatePolicy(requiredOperators, cosigners), OperatorName);
	}

	// What a validator that trusts the CA makes of it, with the keys of the cosigners.
	public MerkleTreeIssuer CreateIssuer(MerkleTreeAuthority authority, params TestMerkleTreeCosigner[] cosigners)
	{
		return new MerkleTreeIssuer(authority, ToKey(), cosigners.Select(static cosigner => cosigner.ToKey()));
	}

	// The certificate that represents the CA (Sec. 5.5), which nothing signed, by default for the serial numbers of every log, with whatever a test changes in its template.
	public Certificate CreateCertificate(ulong minSerial = 1UL << 48, ulong maxSerial = ulong.MaxValue, Func<Template, Template>? change = null)
	{
		byte[] name = Id.EncodeName();
		byte[] parameters = Sequence(AlgorithmIdentifier.FromSignatureAlgorithm(Algorithm).Encoded.ToArray(), RsaTestUtils.Integer(minSerial), RsaTestUtils.Integer(maxSerial));
		Template template = new()
		{
			Subject = name,
			SubjectPublicKeyInfo = ExportSubjectPublicKeyInfo(Key),
			Extensions = [BasicConstraints(true), KeyUsage(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign), new CertificateExtension(CertificateExtension.MerkleTreeAuthority, true, parameters)]
		};

		// id-alg-unsigned (RFC 9925, Sec. 3.1).
		return TestPki.Sign(change?.Invoke(template) ?? template, name, Sequence(Oid("1.3.6.1.5.5.7.6.36")), static _ => []);
	}

	// The standalone certificate of a template, with the signatures of the CA and of the cosigners, from a new log that has other entries before and after its own, the one with the index 5.
	public Certificate Issue(Template template, params TestMerkleTreeCosigner[] cosigners)
	{
		TestMerkleTreeLog log = new(this, size: 5);
		int index = log.Add(template);
		log.Grow(8);
		return log.Issue(index, 4, 8, [this, .. cosigners]);
	}

	// A CA whose certificate this one issues, as Issue does, by default with another name than this one.
	public Authority CreateIntermediate(byte[]? subject = null, params TestMerkleTreeCosigner[] cosigners)
	{
		EcdsaP256 intermediateKey = EcdsaP256.GenerateKey();
		byte[] name = subject ?? Name("CN=Intermediate");
		byte[] keyInfo = ExportSubjectPublicKeyInfo(intermediateKey);
		return new Authority(name, intermediateKey, Issue(new Template { Subject = name, SubjectPublicKeyInfo = keyInfo, Extensions = CaExtensions(keyInfo) }, cosigners));
	}

	// The CA as an ordinary one, which signs with its key what a test has it sign; it shares the key, so it is not to be disposed.
	public Authority ToSigner()
	{
		return new Authority(Id.EncodeName(), Key, CreateCertificate(), Algorithm);
	}

	private static MerkleTreeCosignerPolicy CreatePolicy(int requiredOperators, TestMerkleTreeCosigner[] cosigners)
	{
		return requiredOperators is 0 ? MerkleTreeCosignerPolicy.AuthorityOnly : new MerkleTreeCosignerPolicy(cosigners.Select(static cosigner => cosigner.ToCosigner()), requiredOperators);
	}
}

// A cosigner (Sec. 5.3 of the draft), which signs whatever a test gives it, by default with a new key for the algorithm, or for RSA with the one that the tests share.
internal class TestMerkleTreeCosigner(string id, string operatorName, SignatureAlgorithm algorithm = SignatureAlgorithm.EcdsaSha256, ISignatureKey? key = null) : IDisposable
{
	public TrustAnchorId Id { get; } = TrustAnchorId.Parse(id);

	public string OperatorName { get; } = operatorName;

	public SignatureAlgorithm Algorithm { get; } = algorithm;

	public ISignatureKey Key { get; } = key ?? SignatureTestUtils.KeyTypes.First(type => type.Algorithms.Contains(algorithm)).GenerateKey();

	public SubjectPublicKeyInfo PublicKeyInfo => SubjectPublicKeyInfo.Decode(ExportSubjectPublicKeyInfo(Key));

	// The cosigner as a relying party configures it.
	public MerkleTreeCosigner ToCosigner()
	{
		return new MerkleTreeCosigner(Id, PublicKeyInfo, Algorithm, OperatorName);
	}

	// The cosigner as a validator holds it.
	public MerkleTreeCosignerKey ToKey()
	{
		return new MerkleTreeCosignerKey(Id, PublicKeyInfo, Algorithm, Key);
	}

	// The signature of a CosignedSubtree (Sec. 5.3.1).
	public byte[] Sign(TrustAnchorId logId, ulong timestamp, ulong start, ulong end, byte[] subtreeHash)
	{
		byte[] cosignedSubtree = [.. "subtree/v1\n\0"u8, .. Name(Id), .. Integer(8, timestamp), .. Name(logId), .. Integer(8, start), .. Integer(8, end), .. subtreeHash];
		return SignatureTestUtils.Sign(Key, Algorithm, cosignedSubtree);

		static byte[] Name(TrustAnchorId id)
		{
			return Vector(1, Encoding.ASCII.GetBytes($"oid/1.3.6.1.4.1.{id}"));
		}
	}

	public void Dispose()
	{
		Key.Dispose();
	}
}

// An issuance log of a CA (Sec. 5.2 of the draft), with the certificates of size entries to begin with, each of another subject.
// The entry of a certificate is written from the fields that the certificate is to have, before there is a certificate.
internal sealed class TestMerkleTreeLog
{
	private readonly TestMerkleTreeAuthority _authority;
	private readonly int _number;
	private readonly List<(CertificateParts Fields, byte[] Extensions)> _certificates = [];
	private readonly List<byte[]> _entries = [];

	public TestMerkleTreeLog(TestMerkleTreeAuthority authority, int number = 1, int size = 0)
	{
		_authority = authority;
		_number = number;
		Id = TrustAnchorId.Parse($"{authority.Id}.0.{number}");
		Tree = new TestMerkleTree(_entries);
		Grow(size);
	}

	public TrustAnchorId Id { get; }

	public TestMerkleTree Tree { get; }

	// Adds a certificate with the fields of the template other than its serial number, and with the MTCLogEntryExtensions, one after another, and returns the index of its entry.
	public int Add(Template template, params byte[] extensions)
	{
		return Add(new CertificateParts
		{
			Version = template.Version > 1 ? Tlv(0xA0, RsaTestUtils.Integer(template.Version - 1)) : null,
			Issuer = _authority.Id.EncodeName(),
			Validity = Sequence(Time(template.NotBefore), Time(template.NotAfter)),
			Subject = template.Subject,
			SubjectPublicKeyInfo = template.SubjectPublicKeyInfo,
			AfterSubjectPublicKeyInfo = template.Extensions is [] ? [] : [Extensions([.. template.Extensions.Select(static extension => Extension(extension.Oid, extension.Value.ToArray(), extension.Critical ? [0x01, 0x01, 0xFF] : null))])]
		}, extensions);
	}

	// The same for a certificate whose fields are given as they are; the log determines its serial number and the fields of its signature.
	public int Add(CertificateParts fields, params byte[] extensions)
	{
		_certificates.Add((fields, extensions));
		_entries.Add(LogEntry(fields, extensions));
		return _entries.Count - 1;
	}

	// Adds certificates until the log has size entries.
	public void Grow(int size)
	{
		while (_entries.Count < size)
		{
			Add(LeafTemplate() with { Subject = Name($"CN=Entry {_entries.Count}") });
		}
	}

	// Another log with the same entries, which still name the CA of this one as their issuer, and so with the same tree.
	public TestMerkleTreeLog Copy(TestMerkleTreeAuthority authority, int number)
	{
		TestMerkleTreeLog copy = new(authority, number);

		foreach ((CertificateParts fields, byte[] extensions) in _certificates)
		{
			copy.Add(fields, extensions);
		}

		return copy;
	}

	// The proof of an entry in the subtree [start, end) with the signatures of the cosigners: a standalone certificate has them, and a landmark-relative one has none (Secs. 6.3 and 6.4).
	public TestMerkleTreeProof Prove(int index, int start, int end, params TestMerkleTreeCosigner[] cosigners)
	{
		byte[] hash = Tree.Hash(start, end);
		TestMerkleTreeProof proof = new() { Extensions = _certificates[index].Extensions, Start = (ulong)start, End = (ulong)end, InclusionProof = Tree.InclusionProof(index, start, end) };
		return proof.With([.. cosigners.Select(cosigner => (cosigner.Id.Encoded.ToArray(), cosigner.Sign(Id, 0, (ulong)start, (ulong)end, hash)))]);
	}

	// The fields of the certificate of an entry with the proof (Sec. 6.2).
	public CertificateParts Assemble(int index, TestMerkleTreeProof proof)
	{
		byte[] mtcProof = Sequence(Oid(MtcProofOid));
		return _certificates[index].Fields with { SerialNumber = RsaTestUtils.Integer(((BigInteger)_number << 48) + index), InnerSignature = mtcProof, OuterSignature = mtcProof, SignatureValue = Tlv(0x03, [0x00], proof.Encode()) };
	}

	public Certificate Issue(int index, int start, int end, params TestMerkleTreeCosigner[] cosigners)
	{
		return Certificate.Decode(Assemble(index, Prove(index, start, end, cosigners)).Encode());
	}

	// The checkpoint of the first size entries (Sec. 5.2).
	public MerkleTreeCheckpoint CreateCheckpoint(int size)
	{
		return new MerkleTreeCheckpoint((ulong)size, Tree.Hash(0, size));
	}

	// The signature of a cosigner for the checkpoint of size entries: of that checkpoint, or of a later one of signedSize entries with the proof that the log grew from the one to the other.
	public MerkleTreeCheckpointSignature SignCheckpoint(TestMerkleTreeCosigner cosigner, int size, ulong timestamp = 0, int? signedSize = null)
	{
		byte[] signature = cosigner.Sign(Id, timestamp, 0, (ulong)(signedSize ?? size), Tree.Hash(0, signedSize ?? size));
		return signedSize is { } laterSize
			? new MerkleTreeCheckpointSignature(cosigner.Id, timestamp, signature, CreateCheckpoint(laterSize), Tree.ConsistencyProof(0, size, laterSize))
			: new MerkleTreeCheckpointSignature(cosigner.Id, timestamp, signature);
	}

	// The subtree [start, end) with its proof against the checkpoint of size entries (Sec. 4.4).
	public MerkleTreeSubtree CreateSubtree(int start, int end, int size)
	{
		return new MerkleTreeSubtree((ulong)start, (ulong)end, Tree.Hash(start, end), Tree.ConsistencyProof(start, end, size));
	}

	// The subtrees of the landmarks after the first one, which is only the one before them (Sec. 6.4.1), against the checkpoint of size entries.
	public IEnumerable<MerkleTreeSubtree> CreateSubtrees(IReadOnlyList<MerkleTreeLandmark> landmarks, int size)
	{
		return from pair in landmarks.Zip(landmarks.Skip(1)) from subtree in Cover((int)pair.First.TreeSize, (int)pair.Second.TreeSize) select CreateSubtree(subtree.Start, subtree.End, size);
	}

	// The landmarks with all the evidence that an update needs: the checkpoint of size entries, the signatures of the cosigners, and every subtree.
	public MerkleTreeLandmarkUpdate CreateUpdate(IReadOnlyList<MerkleTreeLandmark> landmarks, int size, params TestMerkleTreeCosigner[] cosigners)
	{
		return new MerkleTreeLandmarkUpdate(_authority.Id, _number, landmarks, CreateCheckpoint(size), cosigners.Select(cosigner => SignCheckpoint(cosigner, size)), CreateSubtrees(landmarks, size));
	}

	// The MTCLogEntry (Sec. 5.2.1) of a certificate with the fields: the extensions, the type tbs_cert_entry, and the TBSCertificateLogEntry without its tag and length, with the algorithm of the key and the hash of the SubjectPublicKeyInfo in place of the key.
	public static byte[] LogEntry(CertificateParts fields, byte[] extensions)
	{
		byte[] publicKeyAlgorithm = new AsnReader(fields.SubjectPublicKeyInfo, AsnEncodingRules.DER).ReadSequence().ReadEncodedValue().ToArray();

		return
		[
			.. Vector(2, extensions), 0x00, 0x01,
			.. fields.Version ?? [], .. fields.Issuer, .. fields.Validity, .. fields.Subject,
			.. publicKeyAlgorithm, .. Tlv(0x04, SHA256.HashData(fields.SubjectPublicKeyInfo)),
			.. fields.AfterSubjectPublicKeyInfo.SelectMany(static field => field)
		];
	}

	// The subtrees that cover the entries from start to before end (Sec. 4.5): they meet at the index between the two that has the most trailing zero bits, and the left one has as many entries as the least power of two that reaches back to start.
	private static IEnumerable<(int Start, int End)> Cover(int start, int end)
	{
		if (end - start is 1)
		{
			return [(start, end)];
		}

		int middle = Enumerable.Range(start + 1, end - start - 1).MaxBy(BitOperations.TrailingZeroCount);
		return [(middle - (int)BitOperations.RoundUpToPowerOf2((uint)(middle - start)), middle), (middle, end)];
	}
}

// The fields of an MTCProof (Sec. 6.2 of the draft), which a test changes before it encodes them.
internal sealed record TestMerkleTreeProof
{
	// id-alg-mtcProof, the signature algorithm of a certificate that has an MTCProof as its signature value.
	public const string MtcProofOid = "1.3.6.1.5.5.7.6.67";

	// The MTCLogEntryExtensions, one after another.
	public byte[] Extensions { get; init; } = [];

	public ulong Start { get; init; }

	public ulong End { get; init; }

	public byte[] InclusionProof { get; init; } = [];

	public IReadOnlyList<(byte[] CosignerId, byte[] Signature)> Cosignatures { get; init; } = [];

	// The proof with more cosignatures, all of them in the order that the draft requires: shorter IDs first, and those of one length byte by byte.
	public TestMerkleTreeProof With(params (byte[] CosignerId, byte[] Signature)[] more)
	{
		return this with { Cosignatures = [.. Cosignatures.Concat(more).OrderBy(static cosignature => cosignature.CosignerId.Length).ThenBy(static cosignature => Convert.ToHexString(cosignature.CosignerId), StringComparer.Ordinal)] };
	}

	public byte[] Encode()
	{
		return [.. Vector(2, Extensions), .. Integer(6, Start), .. Integer(6, End), .. Vector(2, InclusionProof), .. Vector(3, [.. Cosignatures.SelectMany(static cosignature => (byte[])[.. Vector(1, cosignature.CosignerId), .. Vector(2, cosignature.Signature)])])];
	}

	// The contents of a vector of the TLS presentation language after their length, which takes lengthSize bytes.
	public static byte[] Vector(int lengthSize, byte[] contents)
	{
		return [.. Integer(lengthSize, (ulong)contents.Length), .. contents];
	}

	// An integer of the TLS presentation language, which takes size bytes.
	public static byte[] Integer(int size, ulong value)
	{
		byte[] integer = new byte[sizeof(ulong)];
		BinaryPrimitives.WriteUInt64BigEndian(integer, value);
		return integer[^size..];
	}
}
