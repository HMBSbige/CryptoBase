using CryptoBase.Abstractions.Signatures;
using CryptoBase.Tests.Rsa;
using CryptoBase.X509;
using System.Formats.Asn1;
using System.Numerics;
using System.Security.Cryptography.X509Certificates;
using static CryptoBase.Tests.TestUtils;
using static CryptoBase.Tests.X509.TestPki;
using static CryptoBase.Tests.X509.X509TestUtils;

namespace CryptoBase.Tests.X509;

public class MerkleTreeAuthorityTest
{
	private const string Ed25519Oid = "1.3.101.112";
	private const string X25519Oid = "1.3.101.110";

	// The serial number of index 0 of log 1, 2^48.
	private const ulong MinSerialNumber = 0x0001_0000_0000_0000;

	private static readonly byte[] EcdsaWithSha256 = Sequence(Oid("1.2.840.10045.4.3.2"));

	// id-alg-unsigned (RFC 9925, Sec. 3.1).
	private static readonly byte[] Unsigned = Sequence(Oid("1.3.6.1.5.5.7.6.36"));

	// The CA of the examples in draft-ietf-plants-merkle-tree-certs-09, Secs. 8.2 and 8.2.1, 32473.100, as a Name.
	private static readonly byte[] Subject = IdName(0x81, 0xFD, 0x59, 0x64);
	private static readonly TrustAnchorId Id = TrustAnchorId.Parse("32473.100");
	private static readonly SubjectPublicKeyInfo AuthorityKey = Key(1);

	// A certificate that represents the CA as Sec. 5.5 of the draft requires.
	private static readonly Template Valid = new()
	{
		Subject = Subject,
		SubjectPublicKeyInfo = AuthorityKey.Encoded.ToArray(),
		Extensions = [BasicConstraints(true), KeyUsage(X509KeyUsageFlags.KeyCertSign), Extension(ExtensionValue())]
	};

	// The certificate of the CA in the demo of the IETF PLANTS WG, github.com/ietf-plants-wg/merkle-tree-certs, tag draft-ietf-plants-merkle-tree-certs-09 (commit f99228887d21c084b004465ef4c6cabbf6c4b968).
	// The demo gives the CA the ID 32473.1, an ML-DSA-44 key, and the serial numbers from index 0 of log 1 to index 2^48-1 of log 5.
	[Test]
	public async Task ReadsACertificateOfTheReferenceImplementation()
	{
		Certificate certificate = ReadCertificate("mtc-authority.pem");
		MerkleTreeAuthority authority = new(certificate, MerkleTreeCosignerPolicy.AuthorityOnly);

		using (Assert.Multiple())
		{
			await Assert.That(authority.Id.ToString()).IsEqualTo("32473.1");
			await Assert.That(authority.Certificate).IsSameReferenceAs(certificate);
			await Assert.That(authority.GetCarrier()).IsSameReferenceAs(certificate);
			await Assert.That(authority.PublicKeyInfo).IsSameReferenceAs(certificate.PublicKeyInfo);
			await Assert.That(authority.PublicKeyInfo.KeyAlgorithm).IsEqualTo(PublicKeyAlgorithm.MLDsa44);
			await Assert.That(authority.SignatureAlgorithm).IsEqualTo(SignatureAlgorithm.MLDsa44);
			await Assert.That(authority.CosignerPolicy).IsSameReferenceAs(MerkleTreeCosignerPolicy.AuthorityOnly);
			await Assert.That(authority.RevokedSerialNumbers).IsEmpty();
			await AssertAllows(authority, MinSerialNumber, 0x0005_FFFF_FFFF_FFFF);
			await Assert.That(LogsInUse(authority)).IsEquivalentTo((int[])[1, 2, 3, 4, 5], CollectionOrdering.Matching);
		}
	}

	public static IEnumerable<Func<(string, Certificate, string, bool)>> OtherCertificates()
	{
		yield return static () => ("version 1", Create(Valid with { Version = 1, Extensions = [] }), "version 3", false);
		yield return static () => ("another name", Create(Valid with { Subject = Name("CN=32473.100") }), "trust anchor ID", false);
		yield return static () => ("no Merkle Tree CA extension", CreateWithout(CertificateExtension.MerkleTreeAuthority), "no Merkle Tree CA extension", false);
		yield return static () => ("a Merkle Tree CA extension that is not critical", CreateWith(Extension(ExtensionValue(), critical: false)), "not critical", false);
		yield return static () => ("no key usage", CreateWithout(CertificateExtension.KeyUsage), "keyCertSign", false);
		yield return static () => ("another key usage", CreateWith(KeyUsage(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.CrlSign)), "keyCertSign", false);
		yield return static () => ("no basic constraints", CreateWithout(CertificateExtension.BasicConstraints), "assert cA", false);
		yield return static () => ("basic constraints without cA", CreateWith(BasicConstraints(false)), "assert cA", false);
		yield return static () => ("basic constraints with cA and a NULL", CreateWith(new CertificateExtension(CertificateExtension.BasicConstraints, true, Convert.FromHexString("30050101FF0500"))), "assert cA", true);

		foreach ((string name, byte[] value) in MalformedExtensionValues())
		{
			yield return () => (name, CreateWith(Extension(value)), "extension of the certificate is invalid", true);
		}
	}

	// Values that are not an MTCCertificationAuthority (App. A of the draft) in DER, with serial numbers from 2^48 to 2^64-1.
	private static IEnumerable<(string Name, byte[] Value)> MalformedExtensionValues()
	{
		yield return ("a minSerial of log 0", ExtensionValue(minSerial: MinSerialNumber - 1));
		yield return ("a negative minSerial, of the bytes of 2^63", ExtensionValue(minSerial: -(BigInteger.One << 63)));
		yield return ("a maxSerial of log 0", ExtensionValue(maxSerial: MinSerialNumber - 1));
		yield return ("a maxSerial of more than 64 bits, of which the low ones are those of 2^48", ExtensionValue(maxSerial: (BigInteger.One << 64) + MinSerialNumber));
		yield return ("no maxSerial", Sequence(EcdsaWithSha256, RsaTestUtils.Integer(MinSerialNumber)));
		yield return ("no sigAlg", Sequence(RsaTestUtils.Integer(MinSerialNumber), RsaTestUtils.Integer(ulong.MaxValue)));
		yield return ("a third serial number", Sequence(EcdsaWithSha256, RsaTestUtils.Integer(MinSerialNumber), RsaTestUtils.Integer(ulong.MaxValue), RsaTestUtils.Integer(ulong.MaxValue)));
		yield return ("a NULL after the sequence", [.. ExtensionValue(), 0x05, 0x00]);
		yield return ("a minSerial with a leading zero", Sequence(EcdsaWithSha256, Convert.FromHexString("02080001000000000000"), RsaTestUtils.Integer(ulong.MaxValue)));
		yield return ("a length with a leading zero", WithRedundantLengthByte(ExtensionValue()));
		yield return ("nothing", []);
	}

	// Each certificate differs from Valid, which the next test accepts, in one point.
	[Test]
	[MethodDataSource(nameof(OtherCertificates))]
	public async Task RefusesACertificateOfNoMerkleTreeAuthority(string @case, Certificate certificate, string message, bool malformed)
	{
		ArgumentException? exception = await Assert.That(() => new MerkleTreeAuthority(certificate, MerkleTreeCosignerPolicy.AuthorityOnly)).ThrowsExactly<ArgumentException>().WithParameterName("certificate").And.WithMessageContaining(message).Because(@case);

		await Assert.That(exception?.InnerException is AsnContentException).IsEqualTo(malformed).Because(@case);
	}

	[Test]
	[Arguments(MinSerialNumber, ulong.MaxValue)]
	[Arguments(MinSerialNumber, MinSerialNumber)]
	[Arguments(ulong.MaxValue, ulong.MaxValue)]
	[Arguments(0x0003_0000_0000_0064UL, 0x0004_0000_0000_0000UL)]
	public async Task AllowsTheSerialNumbersOfItsCertificate(ulong minSerial, ulong maxSerial)
	{
		MerkleTreeAuthority authority = new(CreateWith(Extension(ExtensionValue(minSerial: minSerial, maxSerial: maxSerial))), MerkleTreeCosignerPolicy.AuthorityOnly);

		using (Assert.Multiple())
		{
			await Assert.That(authority.Id).IsEqualTo(Id);
			await AssertAllows(authority, minSerial, maxSerial);
		}
	}

	// The draft bounds the minSerial and the maxSerial, but does not relate them (Sec. 5.5), so the former may be the greater one.
	// Every serial number is then below the one or above the other, and so revoked (Sec. 7.1).
	[Test]
	[Arguments(MinSerialNumber + 1, MinSerialNumber)]
	[Arguments(ulong.MaxValue, MinSerialNumber)]
	[Arguments(0x0004_0000_0000_0000UL, 0x0003_0000_0000_0064UL)]
	public async Task AllowsNoSerialNumberIfTheLeastIsAboveTheGreatest(ulong minSerial, ulong maxSerial)
	{
		MerkleTreeAuthority authority = new(CreateWith(Extension(ExtensionValue(minSerial: minSerial, maxSerial: maxSerial))), MerkleTreeCosignerPolicy.AuthorityOnly);
		ulong[] serialNumbers = [0, maxSerial - 1, maxSerial, maxSerial + 1, minSerial - 1, minSerial, ulong.MaxValue];

		using (Assert.Multiple())
		{
			await Assert.That(serialNumbers.Where(serialNumber => !authority.IsRevoked(serialNumber))).IsEmpty();
			await Assert.That(LogsInUse(authority)).IsEmpty();
		}
	}

	// The parameters of an algorithm are part of it, so other ones make another algorithm.
	[Test]
	public async Task ReadsTheSignatureAlgorithmWithItsParameters()
	{
		byte[] ecdsaWithNull = Sequence(Oid("1.2.840.10045.4.3.2"), [0x05, 0x00]);
		byte[] ecdsaWithSha1 = Sequence(Oid("1.2.840.10045.4.1"));

		using (Assert.Multiple())
		{
			await Assert.That(Read(EcdsaWithSha256).SignatureAlgorithm).IsEqualTo(SignatureAlgorithm.EcdsaSha256);
			await Assert.That(Read(RsassaPssIdentifier()).SignatureAlgorithm).IsEqualTo(SignatureAlgorithm.RsaPssSha256);
			await Assert.That(static () => Read(RsassaPssIdentifier(saltLength: 20))).ThrowsExactly<NotSupportedException>();
			await Assert.That(static () => Read(RsassaPssIdentifier(withParameters: false))).ThrowsExactly<NotSupportedException>();
			await Assert.That(() => Read(ecdsaWithNull)).ThrowsExactly<NotSupportedException>();
			await Assert.That(() => Read(ecdsaWithSha1)).ThrowsExactly<NotSupportedException>();
			await Assert.That(static () => new MerkleTreeAuthority(Id, AuthorityKey, default, MerkleTreeCosignerPolicy.AuthorityOnly)).ThrowsExactly<NotSupportedException>();
			await Assert.That(static () => new MerkleTreeCosigner(Id, AuthorityKey, default, "Operator")).ThrowsExactly<NotSupportedException>();
		}

		static MerkleTreeAuthority Read(byte[] signatureAlgorithm)
		{
			return new MerkleTreeAuthority(CreateWith(Extension(ExtensionValue(signatureAlgorithm))), MerkleTreeCosignerPolicy.AuthorityOnly);
		}
	}

	// The IDs of Secs. 5.2, 8.2 and 8.2.1 of the draft, and those of the greatest numbers.
	[Test]
	public async Task NamesItsLogsAndLandmarks()
	{
		MerkleTreeAuthority authority = CreateAuthority();

		using (Assert.Multiple())
		{
			await Assert.That(authority.GetLogId(8).ToString()).IsEqualTo("32473.100.0.8");
			await Assert.That(authority.GetLandmarkId(8, 42).ToString()).IsEqualTo("32473.100.1.8.42");
			await Assert.That(authority.GetLandmarkGroupId(8, 42).ToString()).IsEqualTo("32473.100.2.8.42");
			await Assert.That(authority.GetLogId(65535).ToString()).IsEqualTo("32473.100.0.65535");
			await Assert.That(authority.GetLandmarkId(65535, ulong.MaxValue).ToString()).IsEqualTo("32473.100.1.65535.18446744073709551615");
			await Assert.That(authority.GetLandmarkGroupId(65535, ulong.MaxValue).ToString()).IsEqualTo("32473.100.2.65535.18446744073709551615");

			foreach (int logNumber in (int[])[-1, 0, 65536])
			{
				await Assert.That(() => authority.GetLogId(logNumber)).ThrowsExactly<ArgumentOutOfRangeException>().WithParameterName("logNumber");
				await Assert.That(() => authority.GetLandmarkId(logNumber, 1)).ThrowsExactly<ArgumentOutOfRangeException>().WithParameterName("logNumber");
				await Assert.That(() => authority.GetLandmarkGroupId(logNumber, 1)).ThrowsExactly<ArgumentOutOfRangeException>().WithParameterName("logNumber");
			}

			await Assert.That(() => authority.GetLandmarkId(1, 0)).ThrowsExactly<ArgumentOutOfRangeException>().WithParameterName("landmarkNumber");
			await Assert.That(() => authority.GetLandmarkGroupId(1, 0)).ThrowsExactly<ArgumentOutOfRangeException>().WithParameterName("landmarkNumber");
		}
	}

	// An ID of 30 bytes leaves two for 0 and the number of a log, one of which holds a number up to 127.
	[Test]
	public async Task HasAnIdThatLeavesRoomForThoseOfItsLogs()
	{
		byte[] id30 = [.. Enumerable.Repeat((byte)1, 30)];
		byte[] id31 = [.. id30, 1];
		Certificate certificate = Create(Valid with { Subject = IdName(id31) });
		MerkleTreeAuthority[] authorities =
		[
			new(Create(Valid with { Subject = IdName(id30) }), MerkleTreeCosignerPolicy.AuthorityOnly),
			new(TrustAnchorId.Decode(id30), AuthorityKey, SignatureAlgorithm.Ed25519, MerkleTreeCosignerPolicy.AuthorityOnly)
		];

		using (Assert.Multiple())
		{
			foreach (MerkleTreeAuthority authority in authorities)
			{
				await AssertBytesEqual(authority.GetLogId(127).Encoded, (byte[])[.. id30, 0, 127]);
				await Assert.That(() => authority.GetLogId(128)).ThrowsExactly<ArgumentException>();
				await Assert.That(() => authority.GetLandmarkId(1, 1)).ThrowsExactly<ArgumentException>();
				await Assert.That(() => authority.GetLandmarkGroupId(1, 1)).ThrowsExactly<ArgumentException>();
				await Assert.That(authority.FindLogId(128)).IsNull();
				await Assert.That(authority.FindLandmarkGroupId(1, 1)).IsNull();
			}

			await Assert.That(() => new MerkleTreeAuthority(certificate, MerkleTreeCosignerPolicy.AuthorityOnly)).ThrowsExactly<ArgumentException>().WithParameterName("certificate").And.WithMessageContaining("too long");
			await Assert.That(() => new MerkleTreeAuthority(TrustAnchorId.Decode(id31), AuthorityKey, SignatureAlgorithm.Ed25519, MerkleTreeCosignerPolicy.AuthorityOnly)).ThrowsExactly<ArgumentException>().WithParameterName("id").And.WithMessageContaining("too long");
		}
	}

	// The signature of such a cosigner would show no more than that of the CA does.
	[Test]
	public async Task RefusesACosignerThatIsTheAuthority()
	{
		(string Case, MerkleTreeCosigner Cosigner, bool Refused)[] cases =
		[
			("the ID of the CA", Cosigner("32473.100", 2), true),
			("an ID under that of the CA", Cosigner("32473.100.0.1", 2), true),
			("an ID under that of the CA, for a cosigner of its operator", Cosigner("32473.100.0.1", 2, "CA"), true),
			("the key of the CA", Cosigner("32473.200", 1), true),
			("the key of the CA under another algorithm", new MerkleTreeCosigner(TrustAnchorId.Parse("32473.200"), Key(1, X25519Oid), SignatureAlgorithm.Ed25519, "Operator"), true),
			("an ID above that of the CA", Cosigner("32473", 2), false),
			("an ID that starts with the text of that of the CA", Cosigner("32473.1001", 2), false),
			("another ID and key", Cosigner("32473.200", 2), false)
		];

		using (Assert.Multiple())
		{
			foreach ((string @case, MerkleTreeCosigner cosigner, bool refused) in cases)
			{
				MerkleTreeCosignerPolicy policy = new([Cosigner("32473.300", 3), cosigner], 1);
				Func<MerkleTreeAuthority>[] constructors = [() => new MerkleTreeAuthority(Create(Valid), policy, "CA"), () => new MerkleTreeAuthority(Id, AuthorityKey, SignatureAlgorithm.Ed25519, policy, "CA")];

				foreach (Func<MerkleTreeAuthority> constructor in constructors)
				{
					if (refused)
					{
						await Assert.That(constructor).ThrowsExactly<ArgumentException>().WithParameterName("cosignerPolicy").Because(@case);
					}
					else
					{
						await Assert.That(constructor().CosignerPolicy).IsSameReferenceAs(policy).Because(@case);
						await Assert.That(constructor().OperatorName).IsEqualTo("CA").Because(@case);
					}
				}
			}
		}
	}

	// One policy serves several CAs, so it may have a cosigner of the operator of one, here even with the key of that CA (Sec. 5.3), which does not count for that CA but for the others.
	// The cosigners are of three operators, as names that differ in case alone are those of one.
	[Test]
	[Arguments("32473.100", 1, "CA", "200 300 400 500")]
	[Arguments("32473.100", 1, "ca", "200 300 400 500")]
	[Arguments("32473.101", 6, "a", "250 300")]
	public async Task CountsTheOperatorsOtherThanItsOwn(string id, byte key, string operatorName, string counted)
	{
		List<MerkleTreeCosigner> cosigners = [Cosigner("32473.200", 2, "A"), Cosigner("32473.250", 1, "CA"), Cosigner("32473.300", 3, "B"), Cosigner("32473.400", 4, "A"), Cosigner("32473.500", 5, "a")];
		MerkleTreeCosigner[] given = [.. cosigners];
		MerkleTreeCosignerPolicy policy = new(cosigners, 2);
		MerkleTreeCosignerPolicy tooMany = new(cosigners, 3);
		cosigners.Clear();
		MerkleTreeAuthority authority = Create(policy);

		using (Assert.Multiple())
		{
			await Assert.That(authority.Cosigners.Select(static cosigner => cosigner.Id.ToString())).IsEquivalentTo(counted.Split(' ').Select(static last => $"32473.{last}"), CollectionOrdering.Matching);
			await Assert.That(authority.OperatorName).IsEqualTo(operatorName);
			await Assert.That(authority.CosignerPolicy).IsSameReferenceAs(policy);
			await Assert.That(policy.RequiredOperators).IsEqualTo(2);
			await Assert.That(policy.Cosigners).IsEquivalentTo(given, CollectionOrdering.Matching);
			await Assert.That(KeepsItsStore(policy.Cosigners)).IsTrue();
			await Assert.That(() => Create(tooMany)).ThrowsExactly<ArgumentException>().WithParameterName("cosignerPolicy").And.WithMessageContaining("requires cosigners of 3 operators other than that of the CA").And.WithMessageContaining("only 2");
		}

		MerkleTreeAuthority Create(MerkleTreeCosignerPolicy policy)
		{
			return new MerkleTreeAuthority(TrustAnchorId.Parse(id), Key(key), SignatureAlgorithm.Ed25519, policy, operatorName);
		}
	}

	[Test]
	public async Task RequiresNoCosignerWithoutAnOperator()
	{
		MerkleTreeCosigner[] cosigners = [Cosigner("32473.200", 2)];
		MerkleTreeCosignerPolicy policy = MerkleTreeCosignerPolicy.AuthorityOnly;

		using (Assert.Multiple())
		{
			await Assert.That(policy.Cosigners).IsEmpty();
			await Assert.That(policy.RequiredOperators).IsZero();
			await Assert.That(new MerkleTreeAuthority(Create(Valid), policy).OperatorName).IsNull();
			await Assert.That(() => new MerkleTreeAuthority(Create(Valid), new MerkleTreeCosignerPolicy(cosigners, 1))).ThrowsExactly<ArgumentNullException>().WithParameterName("operatorName");
			await Assert.That(() => new MerkleTreeCosignerPolicy(cosigners, 0)).ThrowsExactly<ArgumentOutOfRangeException>().WithParameterName("requiredOperators");
		}
	}

	// Whoever holds a key that two cosigners have would count as two operators.
	[Test]
	public async Task RefusesTwoCosignersWithOneIdOrOneKey()
	{
		MerkleTreeCosigner cosigner = Cosigner("32473.200", 2, "A");
		(string Case, MerkleTreeCosigner?[] Cosigners)[] cases =
		[
			("one ID", [cosigner, Cosigner("32473.200", 3, "B")]),
			("one key", [cosigner, Cosigner("32473.300", 2, "B")]),
			("one key under two algorithms", [cosigner, new MerkleTreeCosigner(TrustAnchorId.Parse("32473.300"), Key(2, X25519Oid), SignatureAlgorithm.EcdsaSha256, "B")]),
			("one instance", [cosigner, cosigner]),
			("null", [cosigner, null])
		];

		using (Assert.Multiple())
		{
			foreach ((string @case, MerkleTreeCosigner?[] cosigners) in cases)
			{
				await Assert.That(() => new MerkleTreeCosignerPolicy(cosigners!, 1)).ThrowsExactly<ArgumentException>().WithParameterName("cosigners").Because(@case);
			}
		}
	}

	[Test]
	[Arguments("")]
	[Arguments(" ")]
	[Arguments(" Operator")]
	[Arguments("Operator\r")]
	[Arguments("Operator\u00A0")]
	public async Task RefusesAnOperatorNameWithWhiteSpaceAroundIt(string operatorName)
	{
		using (Assert.Multiple())
		{
			await Assert.That(() => new MerkleTreeCosigner(Id, AuthorityKey, SignatureAlgorithm.Ed25519, operatorName)).ThrowsExactly<ArgumentException>().WithParameterName("operatorName");
			await Assert.That(() => new MerkleTreeAuthority(Create(Valid), MerkleTreeCosignerPolicy.AuthorityOnly, operatorName)).ThrowsExactly<ArgumentException>().WithParameterName("operatorName");
		}
	}

	// A serial number is (log_number << 48) | index (Sec. 6.2 of the draft).
	[Test]
	public async Task ARangeOfALogHasItsNumberAboveTheIndices()
	{
		using (Assert.Multiple())
		{
			await Assert.That(MerkleTreeSerialNumberRange.FromLog(8, 42, 43)).IsEqualTo(new MerkleTreeSerialNumberRange(0x0008_0000_0000_002A, 0x0008_0000_0000_002B));
			await Assert.That(MerkleTreeSerialNumberRange.FromLog(1)).IsEqualTo(new MerkleTreeSerialNumberRange(MinSerialNumber, 0x0001_FFFF_FFFF_FFFF));
			await Assert.That(MerkleTreeSerialNumberRange.FromLog(65535, 5)).IsEqualTo(new MerkleTreeSerialNumberRange(0xFFFF_0000_0000_0005, ulong.MaxValue));

			await Assert.That(static () => MerkleTreeSerialNumberRange.FromLog(0)).ThrowsExactly<ArgumentOutOfRangeException>().WithParameterName("logNumber");
			await Assert.That(static () => MerkleTreeSerialNumberRange.FromLog(65536)).ThrowsExactly<ArgumentOutOfRangeException>().WithParameterName("logNumber");
			await Assert.That(static () => MerkleTreeSerialNumberRange.FromLog(1, MinSerialNumber)).ThrowsExactly<ArgumentOutOfRangeException>().WithParameterName("firstIndex");
			await Assert.That(static () => MerkleTreeSerialNumberRange.FromLog(1, 2, 1)).ThrowsExactly<ArgumentOutOfRangeException>().WithParameterName("firstIndex");
			await Assert.That(static () => MerkleTreeSerialNumberRange.FromLog(1, 0, MinSerialNumber)).ThrowsExactly<ArgumentOutOfRangeException>().WithParameterName("lastIndex");
			await Assert.That(static () => new MerkleTreeSerialNumberRange(2, 1)).ThrowsExactly<ArgumentOutOfRangeException>().WithParameterName("last");
		}
	}

	// Every choice of three ranges among six serial numbers, around the first one of a log and at the last one, against the definition.
	[Test]
	[Arguments(MinSerialNumber - 2)]
	[Arguments(ulong.MaxValue - 5)]
	public async Task RevokesWhatIsInAnyOfItsRanges(ulong start)
	{
		ulong[] serialNumbers = [.. Enumerable.Range(0, 6).Select(i => start + (ulong)i)];
		MerkleTreeSerialNumberRange[] ranges = [.. from first in serialNumbers from last in serialNumbers where first <= last select new MerkleTreeSerialNumberRange(first, last)];
		List<string> wrong = [];

		foreach (MerkleTreeSerialNumberRange[] revoked in from a in ranges from b in ranges from c in ranges select (MerkleTreeSerialNumberRange[])[a, b, c])
		{
			MerkleTreeAuthority authority = CreateAuthority(revoked);

			foreach (ulong serialNumber in serialNumbers)
			{
				if (authority.IsRevoked(serialNumber) != (serialNumber < MinSerialNumber || revoked.Any(range => range.First <= serialNumber && serialNumber <= range.Last)))
				{
					wrong.Add($"{serialNumber:X} with {string.Join(", ", revoked)}");
				}
			}
		}

		await Assert.That(wrong).IsEmpty();
	}

	public static IEnumerable<Func<(string, MerkleTreeSerialNumberRange[], bool)>> RangesAroundLog3()
	{
		yield return static () => ("the log", [MerkleTreeSerialNumberRange.FromLog(3)], true);

		// A log has at most 2^48-1 entries (Sec. 5.2 of the draft), so none has the index 2^48-1.
		yield return static () => ("every entry that the log can have", [new(0x0003_0000_0000_0000, 0x0003_FFFF_FFFF_FFFE)], true);
		yield return static () => ("all of them but the last one", [new(0x0003_0000_0000_0000, 0x0003_FFFF_FFFF_FFFD)], false);
		yield return static () => ("all of them but the first one", [new(0x0003_0000_0000_0001, 0x0003_FFFF_FFFF_FFFF)], false);
		yield return static () => ("the logs from 2 to 4", [new(0x0002_0000_0000_0000, 0x0004_FFFF_FFFF_FFFF)], true);
		yield return static () => ("the logs 2 and 4", [MerkleTreeSerialNumberRange.FromLog(2), MerkleTreeSerialNumberRange.FromLog(4)], false);
		yield return static () => ("two parts out of order", [new(0x0003_0000_0000_0064, 0x0003_FFFF_FFFF_FFFF), new(0x0002_0000_0000_0005, 0x0003_0000_0000_0063)], true);
		yield return static () => ("two parts and an entry between them", [new(0x0003_0000_0000_0065, 0x0003_FFFF_FFFF_FFFF), new(0x0002_0000_0000_0005, 0x0003_0000_0000_0063)], false);
	}

	[Test]
	[MethodDataSource(nameof(RangesAroundLog3))]
	public async Task RevokesALogWithAllOfItsEntries(string @case, MerkleTreeSerialNumberRange[] revoked, bool expected)
	{
		await Assert.That(CreateAuthority(revoked).IsLogRevoked(3)).IsEqualTo(expected).Because(@case);
	}

	// The certificate allows the first 100 entries of log 5, and the ranges have those.
	[Test]
	public async Task RevokesWhatItsCertificateDoesNotAllowWithItsRanges()
	{
		List<MerkleTreeSerialNumberRange> ranges = [MerkleTreeSerialNumberRange.FromLog(5, 0, 99), MerkleTreeSerialNumberRange.FromLog(2), MerkleTreeSerialNumberRange.FromLog(2, 7)];
		MerkleTreeSerialNumberRange[] given = [.. ranges];
		MerkleTreeAuthority authority = new(CreateWith(Extension(ExtensionValue(minSerial: 0x0002_0000_0000_0000, maxSerial: 0x0005_0000_0000_0063))), MerkleTreeCosignerPolicy.AuthorityOnly) { RevokedSerialNumbers = ranges };
		ranges.Clear();

		using (Assert.Multiple())
		{
			await AssertAllows(authority, 0x0003_0000_0000_0000, 0x0004_FFFF_FFFF_FFFF);
			await Assert.That(LogsInUse(authority)).IsEquivalentTo((int[])[3, 4], CollectionOrdering.Matching);
			await Assert.That(authority.RevokedSerialNumbers).IsEquivalentTo(given, CollectionOrdering.Matching);
		}
	}

	// What a validator takes for the certificate of an authority without one represents the same CA.
	[Test]
	[Arguments(SignatureAlgorithm.Ed25519)]
	[Arguments(SignatureAlgorithm.RsaPssSha384)]
	public async Task HasACertificateThatRepresentsIt(SignatureAlgorithm algorithm)
	{
		MerkleTreeAuthority authority = new(Id, AuthorityKey, algorithm, MerkleTreeCosignerPolicy.AuthorityOnly);
		Certificate carrier = Certificate.Decode(authority.GetCarrier().Encoded.Span);
		MerkleTreeAuthority carried = new(carrier, MerkleTreeCosignerPolicy.AuthorityOnly);

		using (Assert.Multiple())
		{
			await Assert.That(authority.Certificate).IsNull();
			await AssertBytesEqual(authority.GetCarrier().Encoded, carrier.Encoded);
			await AssertBytesEqual(carrier.Subject, Subject);
			await AssertBytesEqual(carrier.Issuer, Subject);
			await AssertBytesEqual(carrier.SignatureAlgorithm.Encoded, Unsigned);
			await Assert.That(carrier.Signature).IsEmpty();
			await Assert.That(carrier.NotBefore).IsEqualTo(DateTimeOffset.UnixEpoch);
			await Assert.That(carrier.NotAfter).IsEqualTo(new DateTimeOffset(9999, 12, 31, 23, 59, 59, TimeSpan.Zero));
			await Assert.That(carrier.KeyUsage).IsEqualTo(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign);
			await Assert.That(carrier.Extensions.All(static extension => extension.Critical)).IsTrue();

			await Assert.That(carried.Id).IsEqualTo(Id);
			await AssertBytesEqual(carried.PublicKeyInfo.Encoded, AuthorityKey.Encoded);
			await Assert.That(carried.SignatureAlgorithm).IsEqualTo(algorithm);
			await AssertAllows(carried, MinSerialNumber, ulong.MaxValue);
		}
	}

	[Test]
	public async Task NullArgumentsThrow()
	{
		Certificate certificate = Create(Valid);
		MerkleTreeCosignerPolicy policy = MerkleTreeCosignerPolicy.AuthorityOnly;

		using (Assert.Multiple())
		{
			await Assert.That(() => new MerkleTreeAuthority(null!, policy)).ThrowsExactly<ArgumentNullException>().WithParameterName("certificate");
			await Assert.That(() => new MerkleTreeAuthority(certificate, null!)).ThrowsExactly<ArgumentNullException>().WithParameterName("cosignerPolicy");
			await Assert.That(() => new MerkleTreeAuthority(certificate, policy) { RevokedSerialNumbers = null! }).ThrowsExactly<ArgumentNullException>().WithParameterName("value");
			await Assert.That(() => new MerkleTreeAuthority(null!, AuthorityKey, SignatureAlgorithm.Ed25519, policy)).ThrowsExactly<ArgumentNullException>().WithParameterName("id");
			await Assert.That(() => new MerkleTreeAuthority(Id, null!, SignatureAlgorithm.Ed25519, policy)).ThrowsExactly<ArgumentNullException>().WithParameterName("publicKeyInfo");
			await Assert.That(static () => new MerkleTreeAuthority(Id, AuthorityKey, SignatureAlgorithm.Ed25519, null!)).ThrowsExactly<ArgumentNullException>().WithParameterName("cosignerPolicy");
			await Assert.That(static () => new MerkleTreeCosigner(null!, AuthorityKey, SignatureAlgorithm.Ed25519, "Operator")).ThrowsExactly<ArgumentNullException>().WithParameterName("id");
			await Assert.That(static () => new MerkleTreeCosigner(Id, null!, SignatureAlgorithm.Ed25519, "Operator")).ThrowsExactly<ArgumentNullException>().WithParameterName("publicKeyInfo");
			await Assert.That(static () => new MerkleTreeCosigner(Id, AuthorityKey, SignatureAlgorithm.Ed25519, null!)).ThrowsExactly<ArgumentNullException>().WithParameterName("operatorName");
			await Assert.That(static () => new MerkleTreeCosignerPolicy(null!, 1)).ThrowsExactly<ArgumentNullException>().WithParameterName("cosigners");
		}
	}

	// The serial numbers from first to last are not revoked, and those beside them are.
	private static async Task AssertAllows(MerkleTreeAuthority authority, ulong first, ulong last)
	{
		await Assert.That(authority.IsRevoked(0)).IsTrue();
		await Assert.That(authority.IsRevoked(first - 1)).IsTrue();
		await Assert.That(authority.IsRevoked(first)).IsFalse();
		await Assert.That(authority.IsRevoked(last)).IsFalse();
		await Assert.That(last is ulong.MaxValue || authority.IsRevoked(last + 1) && authority.IsRevoked(ulong.MaxValue)).IsTrue();
	}

	private static IEnumerable<int> LogsInUse(MerkleTreeAuthority authority)
	{
		return Enumerable.Range(1, 65535).Where(logNumber => !authority.IsLogRevoked(logNumber));
	}

	private static MerkleTreeAuthority CreateAuthority(params MerkleTreeSerialNumberRange[] revoked)
	{
		return new MerkleTreeAuthority(Id, AuthorityKey, SignatureAlgorithm.Ed25519, MerkleTreeCosignerPolicy.AuthorityOnly) { RevokedSerialNumbers = revoked };
	}

	private static MerkleTreeCosigner Cosigner(string id, byte key, string operatorName = "Operator")
	{
		return new MerkleTreeCosigner(TrustAnchorId.Parse(id), Key(key), SignatureAlgorithm.Ed25519, operatorName);
	}

	// A public key of 32 bytes of one value, which no test verifies with.
	private static SubjectPublicKeyInfo Key(byte value, string algorithm = Ed25519Oid)
	{
		return SubjectPublicKeyInfo.Decode(Sequence(Sequence(Oid(algorithm)), Tlv(0x03, [0x00, .. Enumerable.Repeat(value, 32)])));
	}

	// The certificate, which nothing signed.
	private static Certificate Create(Template template)
	{
		return Sign(template, template.Subject, Unsigned, static _ => []);
	}

	// That of Valid with the extension in the place of its own.
	private static Certificate CreateWith(CertificateExtension extension)
	{
		return Create(Valid with { Extensions = [.. Valid.Extensions.Where(other => other.Oid != extension.Oid), extension] });
	}

	private static Certificate CreateWithout(string oid)
	{
		return Create(Valid with { Extensions = [.. Valid.Extensions.Where(extension => extension.Oid != oid)] });
	}

	private static CertificateExtension Extension(byte[] value, bool critical = true)
	{
		return new CertificateExtension(CertificateExtension.MerkleTreeAuthority, critical, value);
	}

	// An MTCCertificationAuthority, by default with ecdsa-with-SHA256 and the serial numbers of all logs.
	private static byte[] ExtensionValue(byte[]? signatureAlgorithm = null, BigInteger? minSerial = null, BigInteger? maxSerial = null)
	{
		return Sequence(signatureAlgorithm ?? EcdsaWithSha256, RsaTestUtils.Integer(minSerial ?? MinSerialNumber), RsaTestUtils.Integer(maxSerial ?? ulong.MaxValue));
	}

	// A Name of one attribute, id-rdna-trustAnchorID, whose value is the RELATIVE-OID (draft-ietf-tls-trust-anchor-ids-08, Sec. 4.1).
	private static byte[] IdName(params byte[] id)
	{
		return Sequence(Tlv(0x31, Sequence(Oid("1.3.6.1.5.5.7.25.3"), Tlv(0x0D, id))));
	}
}
