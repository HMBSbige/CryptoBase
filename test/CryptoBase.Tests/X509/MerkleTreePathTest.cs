using CryptoBase.Abstractions.Signatures;
using CryptoBase.Signatures;
using CryptoBase.Signatures.Ecdsa;
using CryptoBase.Tests.Rsa;
using CryptoBase.Tests.Signatures;
using CryptoBase.X509;
using static CryptoBase.Tests.TestUtils;
using static CryptoBase.Tests.X509.TestMerkleTreeProof;
using static CryptoBase.Tests.X509.TestPki;
using static CryptoBase.Tests.X509.TrustAnchorCertificateValidatorTest;
using static CryptoBase.Tests.X509.X509TestUtils;

namespace CryptoBase.Tests.X509;

// The paths of TrustAnchorCertificateValidator that end at a Merkle Tree CA (draft-ietf-plants-merkle-tree-certs-09), and what makes none.
// MerkleTreeIssuerTest has the checks of a proof, MerkleTreeTrustAnchorTest the configuration of the trust anchors, MerkleTreeLandmarkPathTest the paths that need a landmark, and MerkleTreeRevocationTest the revocation.
internal sealed class MerkleTreePathTest
{
	private const string PolicyOid = "1.3.6.1.4.1.55738.666.4";

	// The serial number of entry 5 of log 1 (Sec. 6.2 of the draft).
	private static readonly byte[] SerialNumberOfAnEntry = [1, 0, 0, 0, 0, 0, 5];

	// A relying party has a CA by its ID, key and algorithm, or by the certificate that represents it (Sec. 5.5 of the draft), which is then the last one of the path.
	// The result names the trust anchor as the caller gave it, and the ordinary trust anchor beside it goes on as before.
	[Test]
	[MatrixDataSource]
	public async Task AcceptsAStandaloneCertificate([Matrix(SignatureAlgorithm.EcdsaSha256, SignatureAlgorithm.MLDsa44)] SignatureAlgorithm algorithm, [Matrix(0, 2)] int requiredOperators, [Matrix(false, true)] bool hasCertificate)
	{
		using Authority root = Authority.CreateRoot();
		using Authority intermediate = root.CreateIntermediate();
		using TestMerkleTreeAuthority ca = new(algorithm: algorithm);
		using TestMerkleTreeCosigner mirror = new("32473.2", "Mirror", algorithm);
		using TestMerkleTreeCosigner witness = new("32473.3", "Witness");
		Certificate certificate = ca.CreateCertificate();
		Certificate leaf = ca.Issue(LeafTemplate(), mirror, witness);
		Certificate ordinaryLeaf = intermediate.IssueLeaf();
		TrustAnchor authority = new(hasCertificate ? ca.Trust(certificate, requiredOperators, mirror, witness) : ca.Trust(requiredOperators, mirror, witness));
		TrustAnchor ordinary = new(root.Certificate);
		using TrustAnchorCertificateValidator validator = new([ordinary, authority], SignatureKey.ImportSubjectPublicKeyInfo);

		CertificateValidationResult result = await Validate(validator, [leaf], hostName: "example.com");
		CertificateValidationResult ordinaryResult = await Validate(validator, [ordinaryLeaf, intermediate.Certificate], hostName: "example.com");

		using (Assert.Multiple())
		{
			await AssertValid(result, hasCertificate ? [leaf, certificate] : [leaf]);
			await Assert.That(result.TrustAnchor).IsSameReferenceAs(authority);
			await AssertValid(ordinaryResult, ordinaryLeaf, intermediate.Certificate, root.Certificate);
			await Assert.That(ordinaryResult.TrustAnchor).IsSameReferenceAs(ordinary);
		}
	}

	// The cosigner of the operator of the CA is one of the policy, but shows no more than the CA itself.
	[Test]
	public async Task RefusesACertificateThatTooFewCosignersSigned()
	{
		using TestMerkleTreeAuthority ca = new();
		using TestMerkleTreeCosigner own = new("32473.4", ca.OperatorName);
		using TestMerkleTreeCosigner mirror = new("32473.2", "Mirror");
		using TestMerkleTreeCosigner witness = new("32473.3", "Witness");
		TrustAnchor authority = new(ca.Trust(2, own, mirror, witness));
		Certificate leaf = ca.Issue(LeafTemplate(), own, mirror);

		CertificateValidationResult result = await Validate([authority], [leaf]);

		using (Assert.Multiple())
		{
			await AssertInvalid(result, [CertificateValidationError.InvalidSignature], CertificatePathEnd.TrustAnchor, leaf);
			await Assert.That(result.TrustAnchor).IsSameReferenceAs(authority);
			await Assert.That(result.Message).IsEqualTo("The subtree [4, 8) of log 1 of the trust anchor (32473.1), in which the peer's certificate (CN=Leaf) is proven, is not one of an active landmark that the validator knows, and has valid signatures of cosigners of only 1 of the 2 other operators that the policy of the CA requires.");
		}
	}

	// Each case is one problem, of a certificate that the CA issued with it, or of the certificate of the CA.
	public static IEnumerable<Func<(string Case, Func<Template> CreateLeaf, Func<Template, Template> ChangeAuthority, CertificateValidationError Error)>> Problems()
	{
		CertificateExtension unknown = new("1.3.6.1.4.1.55738.666.2", true, [0x05, 0x00]);

		yield return static () => ("the certificate of another host", static () => LeafTemplate() with { Extensions = [SubjectAlternativeNames("example.org")] }, static ca => ca, CertificateValidationError.NameMismatch);
		yield return static () => ("an expired certificate", static () => LeafTemplate() with { NotAfter = Now.AddSeconds(-1) }, static ca => ca, CertificateValidationError.Expired);
		yield return static () => ("a certificate that is not yet valid", static () => LeafTemplate() with { NotBefore = Now.AddSeconds(1) }, static ca => ca, CertificateValidationError.Expired);
		yield return static () => ("the certificate of a client", static () => LeafTemplate(ExtendedKeyUsage(ClientAuthenticationOid)), static ca => ca, CertificateValidationError.NotValidForUsage);
		yield return () => ("a certificate with an unknown critical extension", () => LeafTemplate(unknown), static ca => ca, CertificateValidationError.NotValidForUsage);
		yield return static () => ("an expired CA", static () => LeafTemplate(), static ca => ca with { NotAfter = Now.AddSeconds(-1) }, CertificateValidationError.Expired);
		yield return static () => ("a CA for the certificates of clients", static () => LeafTemplate(), static ca => With(ca, ExtendedKeyUsage(ClientAuthenticationOid)), CertificateValidationError.NotValidForUsage);
		yield return static () => ("a CA for other names", static () => LeafTemplate(), static ca => With(ca, NameConstraints([Tlv(0x82, "example.org"u8.ToArray())])), CertificateValidationError.NotValidForUsage);
		yield return () => ("a CA with an unknown critical extension", static () => LeafTemplate(), ca => With(ca, unknown), CertificateValidationError.NotValidForUsage);

		static Template With(Template template, CertificateExtension extension)
		{
			return template with { Extensions = [.. template.Extensions, extension] };
		}
	}

	// A proof stands for the signature alone, and the certificate of a Merkle Tree CA restricts what it issues as that of any trust anchor does.
	[Test]
	[MethodDataSource(nameof(Problems))]
	public async Task HoldsAProvenCertificateToEveryOtherCheck(string @case, Func<Template> createLeaf, Func<Template, Template> changeAuthority, CertificateValidationError error)
	{
		using TestMerkleTreeAuthority ca = new();
		Certificate certificate = ca.CreateCertificate(change: changeAuthority);
		Certificate leaf = ca.Issue(createLeaf());
		using TrustAnchorCertificateValidator validator = new([new TrustAnchor(ca.Trust(certificate))], SignatureKey.ImportSubjectPublicKeyInfo);

		await AssertInvalid(await Validate(validator, [leaf], hostName: "example.com"), [error], CertificatePathEnd.TrustAnchor, @case, [leaf, certificate]);
	}

	[Test]
	[Arguments(true)]
	[Arguments(false)]
	public async Task RequiresAnAcceptablePolicyOfAProvenCertificate(bool hasPolicy)
	{
		using TestMerkleTreeAuthority ca = new();
		Certificate leaf = ca.Issue(LeafTemplate(CertificatePolicies(hasPolicy ? PolicyOid : $"{PolicyOid}.1")));
		using TrustAnchorCertificateValidator validator = new([new TrustAnchor(ca.Trust())], SignatureKey.ImportSubjectPublicKeyInfo) { InitialPolicies = [PolicyOid], RequireExplicitPolicy = true };

		CertificateValidationResult result = await Validate(validator, [leaf]);

		if (hasPolicy)
		{
			await AssertValid(result, leaf);
		}
		else
		{
			await AssertInvalid(result, [CertificateValidationError.NotValidForUsage], CertificatePathEnd.TrustAnchor, leaf);
		}
	}

	// The filter is asked about a path that passes the other checks, as the result has it, and what the search verified before it refuses the path is not verified again.
	[Test]
	[Arguments(false)]
	[Arguments(true)]
	public async Task AsksThePathFilterAboutAProvenCertificateAlone(bool hasCertificate)
	{
		using TestMerkleTreeAuthority ca = new();
		TestMerkleTreeLog issuanceLog = new(ca, size: 8);
		Certificate certificate = ca.CreateCertificate();
		Certificate leaf = issuanceLog.Issue(5, 4, 8, ca);
		Certificate unsigned = issuanceLog.Issue(5, 4, 8);
		Certificate[] path = hasCertificate ? [leaf, certificate] : [leaf];
		TrustAnchor authority = new(hasCertificate ? ca.Trust(certificate) : ca.Trust());
		List<(IReadOnlyList<Certificate> Path, TrustAnchor TrustAnchor)> asked = [];
		KeyLog log = new();
		using TrustAnchorCertificateValidator validator = new([authority], log.Import)
		{
			PathFilter = (_, candidate, trustAnchor) =>
			{
				asked.Add((candidate, trustAnchor));
				return CertificateValidationError.UntrustedRoot;
			}
		};

		using (Assert.Multiple())
		{
			await Assert.That((await Validate(validator, [unsigned])).Error).IsEqualTo(CertificateValidationError.InvalidSignature);
			await Assert.That(asked).IsEmpty();
			await AssertInvalid(await Validate(validator, [leaf]), [CertificateValidationError.UntrustedRoot], CertificatePathEnd.TrustAnchor, path);
			await Assert.That(asked).HasSingleItem();
			await Assert.That(asked[0].Path).IsEquivalentTo(path, CollectionOrdering.Matching);
			await Assert.That(asked[0].TrustAnchor).IsSameReferenceAs(authority);
			await Assert.That(log.Verifications).IsEqualTo(1);
		}
	}

	// Any CA may certify a name, and choose a serial number, that are those of a Merkle Tree CA and of an entry of its log: what comes of it is worth as much as the ordinary trust anchor above it, and nothing under the Merkle Tree CA.
	[Test]
	public async Task ACAWithTheNameOfAMerkleTreeCAIsNotThatCA()
	{
		using Authority root = Authority.CreateRoot();
		using TestMerkleTreeAuthority ca = new();
		using Authority namesake = root.CreateIntermediate(subject: ca.Id.EncodeName());
		Certificate leaf = namesake.Issue(LeafTemplate() with { SerialNumber = SerialNumberOfAnEntry });
		TrustAnchor ordinary = new(root.Certificate);
		TrustAnchor authority = new(new MerkleTreeAuthority(ca.Id, ca.PublicKeyInfo, ca.Algorithm, MerkleTreeCosignerPolicy.AuthorityOnly) { RevokedSerialNumbers = [MerkleTreeSerialNumberRange.FromLog(1)] });

		CertificateValidationResult result = await Validate([authority, ordinary], [leaf, namesake.Certificate]);

		using (Assert.Multiple())
		{
			await AssertInvalid(await Validate([authority], [leaf, namesake.Certificate]), [CertificateValidationError.InvalidSignature], CertificatePathEnd.TrustAnchor, leaf);
			await AssertValid(result, leaf, namesake.Certificate, root.Certificate);
			await Assert.That(result.TrustAnchor).IsSameReferenceAs(ordinary);
		}
	}

	// A proof is a signature under no issuer but one that the caller trusts as a Merkle Tree CA, not even under one of its name and key; until the issuer is known it is no problem of the certificate.
	// The AlgorithmIdentifier of id-alg-mtcProof has no parameters (Sec. 6.2 of the draft); with some, it is that of nothing that is known.
	[Test]
	public async Task AProofUnderAnotherIssuerIsAnInvalidSignature()
	{
		using Authority root = Authority.CreateRoot();
		using TestMerkleTreeAuthority ca = new();
		byte[] keyInfo = ca.PublicKeyInfo.Encoded.ToArray();
		Certificate leaf = ca.Issue(LeafTemplate());
		Certificate namesake = root.Issue(new Template { Subject = ca.Id.EncodeName(), SubjectPublicKeyInfo = keyInfo, Extensions = CaExtensions(keyInfo) });
		Certificate withParameters = Sign(LeafTemplate(), root.Name, Sequence(Oid(MtcProofOid), [0x05, 0x00]), static _ => new byte[18]);

		CertificateValidationResult result = await Validate([new TrustAnchor(ca.Id.EncodeName(), ca.PublicKeyInfo)], [leaf]);

		using (Assert.Multiple())
		{
			await AssertInvalid(result, [CertificateValidationError.InvalidSignature], CertificatePathEnd.TrustAnchor, leaf);
			await Assert.That(result.Message).IsEqualTo("The peer's certificate (CN=Leaf) has a proof of a Merkle Tree CA in place of a signature, but the trust anchor (32473.1) is not one that the validator trusts.");
			await AssertInvalid(await Validate([new TrustAnchor(root.Certificate)], [leaf, namesake]), [CertificateValidationError.InvalidSignature], CertificatePathEnd.TrustAnchor, leaf, namesake, root.Certificate);
			await AssertInvalid(await Validate([new TrustAnchor(root.Certificate)], [leaf]), [CertificateValidationError.UntrustedRoot], CertificatePathEnd.MissingIssuer, leaf);
			await AssertInvalid(await Validate([new TrustAnchor(root.Certificate)], [withParameters]), [CertificateValidationError.UnsupportedAlgorithm], CertificatePathEnd.TrustAnchor, withParameters, root.Certificate);
		}
	}

	// Only a trust anchor issues a certificate with a proof, so that no issuer of one is worth retrieving, neither for a CA that the validator does not trust nor for a landmark that it does not know, and neither is that of another certificate that the peer presents with it.
	[Test]
	[Arguments(false, CertificateValidationError.UntrustedRoot, CertificatePathEnd.MissingIssuer)]
	[Arguments(true, CertificateValidationError.InvalidSignature, CertificatePathEnd.TrustAnchor)]
	public async Task RetrievesNoIssuerOfAProvenCertificate(bool isTrusted, CertificateValidationError error, CertificatePathEnd end)
	{
		using Authority root = Authority.CreateRoot();
		using TestMerkleTreeAuthority ca = new();
		TestMerkleTreeLog log = new(ca, size: 5);
		log.Add(LeafTemplate(TrustAnchorRetrievalTest.Aia(["http://ca.test/issuer.cer"])));
		log.Grow(8);
		Certificate leaf = log.Issue(5, 4, 6);
		Certificate other = root.IssueLeaf(more: [TrustAnchorRetrievalTest.Aia(["http://ca.test/other.cer"])]);
		TrustAnchorRetrievalTest.FakeRetriever retriever = new();

		CertificateValidationResult result = await Validate([isTrusted ? new TrustAnchor(ca.Trust()) : new TrustAnchor(root.Certificate)], [leaf, other], retriever: retriever);

		using (Assert.Multiple())
		{
			await AssertInvalid(result, [error], end, leaf);
			await Assert.That(retriever.Requests).IsEmpty();
		}
	}

	// A peer may present the certificate of an intermediate CA that a Merkle Tree CA issued to a validator that does not trust that CA, but another one that issued a certificate to the same intermediate CA.
	[Test]
	public async Task RetrievesTheOrdinaryCertificateOfACAWithAProvenOne()
	{
		using Authority root = Authority.CreateRoot();
		using Authority intermediate = root.CreateIntermediate();
		using TestMerkleTreeAuthority ca = new();
		byte[] keyInfo = intermediate.Certificate.PublicKeyInfo.Encoded.ToArray();
		Certificate proven = ca.Issue(new Template { Subject = intermediate.Name, SubjectPublicKeyInfo = keyInfo, Extensions = [.. CaExtensions(keyInfo), TrustAnchorRetrievalTest.Aia(["http://mtc.test/ca.cer"])] });
		Certificate leaf = intermediate.IssueLeaf(more: [TrustAnchorRetrievalTest.Aia(["http://ca.test/issuer.cer"])]);
		TrustAnchorRetrievalTest.FakeRetriever retriever = new() { ["http://ca.test/issuer.cer"] = intermediate.Certificate.Encoded.ToArray() };

		CertificateValidationResult result = await Validate([new TrustAnchor(root.Certificate)], [leaf, proven], retriever: retriever);

		using (Assert.Multiple())
		{
			await AssertValid(result, leaf, intermediate.Certificate, root.Certificate);
			await Assert.That(retriever.Requests.Select(static request => request.Uri.AbsoluteUri)).IsEquivalentTo(["http://ca.test/issuer.cer"]);
		}
	}

	// Secs. 5.4 and 7.2 of the draft: the key of a Merkle Tree CA signs no certificate, so one that it did sign is not valid, whatever certificate of the CA a peer presents with it, and is not self-signed either.
	[Test]
	public async Task TheKeyOfAMerkleTreeCAVerifiesNoCertificate()
	{
		using TestMerkleTreeAuthority ca = new();
		Authority signer = ca.ToSigner();
		byte[] keyInfo = ca.PublicKeyInfo.Encoded.ToArray();
		byte[] otherName = Name("CN=Other");
		Template template = LeafTemplate() with { SerialNumber = SerialNumberOfAnEntry };
		Template ofCA = template with { Subject = signer.Name, SubjectPublicKeyInfo = keyInfo, Extensions = CaExtensions(keyInfo) };
		Certificate leaf = signer.Issue(template);
		Certificate selfSigned = signer.Issue(ofCA);
		Certificate withExtension = signer.Issue(ofCA with { Extensions = [.. ofCA.Extensions, AuthorityExtension()] });
		Certificate withOtherName = Sign(ofCA with { Subject = otherName }, otherName, ca.Key, ca.Algorithm);
		Certificate unsupported = Sign(template, signer.Name, Sequence(Oid("1.3.6.1.4.1.55738.666.1")), static _ => [0x00]);
		Certificate inPlaceOfAProof = Sign(template, signer.Name, Sequence(Oid(MtcProofOid)), tbs => SignatureTestUtils.Sign(ca.Key, ca.Algorithm, tbs));

		using (Assert.Multiple())
		{
			// The signatures are those of an ordinary CA of the same name and key.
			await AssertValid(await Validate([new TrustAnchor(selfSigned)], [leaf]), leaf, selfSigned);
			await AssertInvalid(await Validate([new TrustAnchor(selfSigned)], [withOtherName]), [CertificateValidationError.UntrustedRoot], CertificatePathEnd.UntrustedRoot, withOtherName);

			foreach ((MerkleTreeAuthority authority, Certificate[] end) in ((MerkleTreeAuthority, Certificate[])[])[(ca.Trust(), []), (ca.Trust(signer.Certificate), [signer.Certificate])])
			{
				foreach (Certificate[] presented in (Certificate[][])[[leaf], [leaf, selfSigned], [leaf, withExtension], [leaf, signer.Certificate], [selfSigned]])
				{
					await AssertInvalid(await Validate([new TrustAnchor(authority)], presented), [CertificateValidationError.InvalidSignature], CertificatePathEnd.TrustAnchor, [presented[0], .. end]);
				}

				await AssertInvalid(await Validate([new TrustAnchor(authority)], [unsupported]), [CertificateValidationError.UnsupportedAlgorithm, CertificateValidationError.InvalidSignature], CertificatePathEnd.TrustAnchor, [unsupported, .. end]);
				await AssertInvalid(await Validate([new TrustAnchor(authority)], [inPlaceOfAProof]), [CertificateValidationError.Malformed], CertificatePathEnd.TrustAnchor, [inPlaceOfAProof, .. end]);
				await AssertInvalid(await Validate([new TrustAnchor(authority)], [withOtherName]), [CertificateValidationError.UntrustedRoot], CertificatePathEnd.MissingIssuer, withOtherName);
			}
		}
	}

	// The certificate of a Merkle Tree CA is worth something only to the caller, who makes a trust anchor of it.
	// Presented by a peer it is no path of its own, not even the very one that the caller has, or that the validator makes for a CA without one, and it leads to nothing, whoever certified it.
	[Test]
	public async Task TheCertificateOfAMerkleTreeCAIsOfNoUseToAPeer()
	{
		using Authority root = Authority.CreateRoot();
		using TestMerkleTreeAuthority ca = new();
		byte[] keyInfo = ca.PublicKeyInfo.Encoded.ToArray();
		Certificate certificate = ca.CreateCertificate();
		Certificate carrier = new TrustAnchor(ca.Trust()).GetCarrier();
		Certificate certified = root.Issue(new Template { Subject = ca.Id.EncodeName(), SubjectPublicKeyInfo = keyInfo, Extensions = [.. CaExtensions(keyInfo), AuthorityExtension()] });
		Certificate leaf = ca.Issue(LeafTemplate());
		TrustAnchor ordinary = new(root.Certificate);

		using (Assert.Multiple())
		{
			await AssertInvalid(await Validate([new TrustAnchor(ca.Trust(certificate))], [certificate]), [CertificateValidationError.UnsupportedAlgorithm, CertificateValidationError.UntrustedRoot, CertificateValidationError.NotValidForUsage], CertificatePathEnd.MissingIssuer, certificate);
			await AssertInvalid(await Validate([new TrustAnchor(ca.Trust())], [carrier]), [CertificateValidationError.UnsupportedAlgorithm, CertificateValidationError.UntrustedRoot, CertificateValidationError.NotValidForUsage], CertificatePathEnd.MissingIssuer, carrier);
			await AssertInvalid(await Validate([new TrustAnchor(ca.Trust())], [certificate]), [CertificateValidationError.UnsupportedAlgorithm, CertificateValidationError.InvalidSignature, CertificateValidationError.NotValidForUsage], CertificatePathEnd.TrustAnchor, certificate);
			await AssertInvalid(await Validate([ordinary], [leaf, certificate]), [CertificateValidationError.UnsupportedAlgorithm, CertificateValidationError.UntrustedRoot, CertificateValidationError.NotValidForUsage], CertificatePathEnd.MissingIssuer, leaf, certificate);
			await AssertInvalid(await Validate([ordinary], [leaf, certified]), [CertificateValidationError.NotValidForUsage], CertificatePathEnd.TrustAnchor, leaf, certified, root.Certificate);

			// It does no harm beside a certificate of a CA that the validator trusts.
			await AssertValid(await Validate([ordinary, new TrustAnchor(ca.Trust())], [leaf, certified, carrier, certificate]), leaf);
			await AssertValid(await Validate([ordinary, new TrustAnchor(ca.Trust(certificate))], [leaf, certified, carrier, certificate]), leaf, certificate);
		}
	}

	// The certificate of a Merkle Tree CA may be in a file of roots that a caller makes ordinary trust anchors of: it gives no trust, and does not stand in the way of the others.
	// Whoever trusts the CA itself may have it there too, before or after the CA.
	[Test]
	public async Task TheCertificateOfAMerkleTreeCAAmongTheRootsGivesNoTrust()
	{
		using Authority root = Authority.CreateRoot();
		using TestMerkleTreeAuthority ca = new();
		Certificate certificate = ca.CreateCertificate();
		Certificate proven = ca.Issue(LeafTemplate());
		Certificate signed = ca.ToSigner().Issue(LeafTemplate());
		Certificate ordinaryLeaf = root.IssueLeaf();
		TrustAnchor[] roots = [new(certificate), new(root.Certificate)];
		TrustAnchor authority = new(ca.Trust(certificate));
		using TrustAnchorCertificateValidator validator = new(roots, SignatureKey.ImportSubjectPublicKeyInfo);

		CertificateValidationResult result = await Validate(validator, [signed]);

		using (Assert.Multiple())
		{
			await AssertValid(await Validate(validator, [ordinaryLeaf]), ordinaryLeaf, root.Certificate);
			await AssertInvalid(result, [CertificateValidationError.NotValidForUsage], CertificatePathEnd.TrustAnchor, signed, certificate);
			await Assert.That(result.Message).IsEqualTo("The trust anchor (32473.1) is the certificate of a Merkle Tree CA, which only a trust anchor made from a MerkleTreeAuthority may be.");
			await AssertInvalid(await Validate(validator, [proven]), [CertificateValidationError.InvalidSignature, CertificateValidationError.NotValidForUsage], CertificatePathEnd.TrustAnchor, proven, certificate);
			await AssertInvalid(await Validate(validator, [certificate]), [CertificateValidationError.NotValidForUsage], CertificatePathEnd.TrustAnchor, certificate);
			await Assert.That(validator.TrustAnchorSubjects).IsEquivalentTo([root.Name], ByteMemoryComparer.Instance);
			await Assert.That(validator.GetTrustAnchorIds(Now)).IsEmpty();

			foreach (TrustAnchor[] trustAnchors in (TrustAnchor[][])[[.. roots, authority], [authority, .. roots]])
			{
				CertificateValidationResult trusted = await Validate(trustAnchors, [proven]);
				await AssertValid(trusted, proven, certificate);
				await Assert.That(trusted.TrustAnchor).IsSameReferenceAs(authority);
				await AssertInvalid(await Validate(trustAnchors, [signed]), [CertificateValidationError.InvalidSignature], CertificatePathEnd.TrustAnchor, signed, certificate);
			}
		}
	}

	// Sec. 5.5 of the draft: the extension must be critical, and says that the key is that of a Merkle Tree CA, which a validator trusts only by a MerkleTreeAuthority, and which signs no certificate, not even its own.
	// It says so even if its value does not decode.
	[Test]
	[MatrixDataSource]
	public async Task RefusesTheExtensionInAnyOtherCertificate([Matrix(false, true)] bool critical, [Matrix(false, true)] bool isValid)
	{
		CertificateExtension extension = AuthorityExtension(critical, isValid);
		using Authority root = Authority.CreateRoot();
		using Authority intermediate = root.CreateIntermediate(more: [extension]);
		using Authority selfSigned = Authority.CreateRoot("CN=Other", more: [extension]);
		using TestMerkleTreeAuthority ca = new(key: selfSigned.Key);
		Certificate leaf = intermediate.IssueLeaf();
		Certificate leafOfSelfSigned = selfSigned.IssueLeaf();
		Certificate peer = root.IssueLeaf(more: [extension]);

		// As an ordinary trust anchor, its certificate is not named, and is no conflict with the Merkle Tree CA whose key and ID it has.
		using TrustAnchorCertificateValidator validator = new([new TrustAnchor(selfSigned.Certificate, ca.Id), new TrustAnchor(root.Certificate), new TrustAnchor(ca.Trust())], SignatureKey.ImportSubjectPublicKeyInfo);

		using (Assert.Multiple())
		{
			await Assert.That(validator.TrustAnchorSubjects).IsEquivalentTo([root.Name], ByteMemoryComparer.Instance);
			await AssertInvalid(await Validate([new TrustAnchor(root.Certificate)], [peer]), [critical ? CertificateValidationError.NotValidForUsage : CertificateValidationError.Malformed], CertificatePathEnd.TrustAnchor, peer, root.Certificate);
			await AssertInvalid(await Validate([new TrustAnchor(selfSigned.Certificate)], [leafOfSelfSigned]), [critical ? CertificateValidationError.NotValidForUsage : CertificateValidationError.Malformed], CertificatePathEnd.TrustAnchor, leafOfSelfSigned, selfSigned.Certificate);
			await AssertInvalid(await Validate([new TrustAnchor(root.Certificate)], [selfSigned.Certificate]), critical ? [CertificateValidationError.UntrustedRoot, CertificateValidationError.NotValidForUsage] : [CertificateValidationError.Malformed, CertificateValidationError.UntrustedRoot], CertificatePathEnd.MissingIssuer, selfSigned.Certificate);
			await AssertInvalid(await Validate([new TrustAnchor(root.Certificate)], [leaf, intermediate.Certificate]), critical ? [CertificateValidationError.NotValidForUsage] : [CertificateValidationError.Malformed, CertificateValidationError.NotValidForUsage], CertificatePathEnd.TrustAnchor, leaf, intermediate.Certificate, root.Certificate);
		}
	}

	// A certificate of an ordinary CA for the key of a Merkle Tree CA makes no issuer of it, even without the extension, and whether the peer presents it or the validator retrieves it.
	// The key of a cosigner is under no such rule: one that claims the key of an ordinary CA does not keep that CA from issuing certificates.
	[Test]
	[Arguments(false)]
	[Arguments(true)]
	public async Task AnIntermediateCertificateMayNotHaveTheKeyOfAMerkleTreeCA(bool isRetrieved)
	{
		const string uri = "http://ca.test/intermediate.cer";
		using Authority root = Authority.CreateRoot();
		using Authority intermediate = root.CreateIntermediate();
		using TestMerkleTreeAuthority ca = new(key: intermediate.Key);
		using TestMerkleTreeAuthority other = new();
		using TestMerkleTreeCosigner mirror = new("32473.2", "Mirror", key: intermediate.Key);
		Certificate leaf = intermediate.IssueLeaf(more: [TrustAnchorRetrievalTest.Aia([uri])]);
		TrustAnchorRetrievalTest.FakeRetriever retriever = new() { [uri] = intermediate.Certificate.Encoded.ToArray() };
		TrustAnchor ordinary = new(root.Certificate);
		Certificate[] presented = isRetrieved ? [leaf] : [leaf, intermediate.Certificate];

		using (Assert.Multiple())
		{
			await AssertInvalid(await Validate([ordinary, new TrustAnchor(ca.Trust())], presented, retriever: retriever), [CertificateValidationError.NotValidForUsage], CertificatePathEnd.TrustAnchor, leaf, intermediate.Certificate, root.Certificate);
			await AssertValid(await Validate([ordinary, new TrustAnchor(other.Trust(1, mirror))], presented, retriever: retriever), leaf, intermediate.Certificate, root.Certificate);
		}
	}

	// Sec. 12.9 of the draft: no log has what a CA below a Merkle Tree CA issues, so one that is held to transparency issues only the certificate of the peer, whoever signed that of the other CA.
	// A path length of zero would not ensure it, as it lets a self-issued certificate pass (RFC 5280, Sec. 6.1.4 (l)); the key of that one is not the key of its issuer, so that the certificate of the peer fails under the Merkle Tree CA itself, which is the shorter path to report.
	[Test]
	[Arguments(0, null, false, null)]
	[Arguments(0, null, true, null)]
	[Arguments(0, 0, false, CertificateValidationError.NotValidForUsage)]
	[Arguments(0, 0, true, null)]
	[Arguments(1, null, false, CertificateValidationError.NotValidForUsage)]
	[Arguments(1, 0, true, CertificateValidationError.InvalidSignature)]
	public async Task IssuesAnotherCAOnlyWithoutTransparency(int requiredOperators, int? pathLength, bool isSelfIssued, CertificateValidationError? error)
	{
		using TestMerkleTreeAuthority ca = new();
		using TestMerkleTreeCosigner mirror = new("32473.2", "Mirror");
		using Authority subordinate = ca.CreateIntermediate(isSelfIssued ? ca.Id.EncodeName() : null, mirror);
		Certificate certificate = ca.CreateCertificate(change: template => template with { Extensions = [BasicConstraints(true, pathLength), .. template.Extensions[1..]] });
		Certificate leaf = subordinate.IssueLeaf();
		TrustAnchor authority = new(ca.Trust(certificate, requiredOperators, mirror));

		CertificateValidationResult result = await Validate([authority], [leaf, subordinate.Certificate]);

		using (Assert.Multiple())
		{
			// The certificate of the other CA is one that the Merkle Tree CA issued.
			await AssertValid(await Validate([authority], [subordinate.Certificate]), subordinate.Certificate, certificate);

			if (error is { } expected)
			{
				await AssertInvalid(result, [expected], CertificatePathEnd.TrustAnchor, isSelfIssued ? [leaf, certificate] : [leaf, subordinate.Certificate, certificate]);
			}
			else
			{
				await AssertValid(result, leaf, subordinate.Certificate, certificate);
			}
		}
	}

	internal static async Task<CertificateValidationResult> Validate(TrustAnchorCertificateValidator validator, Certificate[] presented, DateTimeOffset? time = null, string? hostName = null, byte[]? stapledOcspResponse = null)
	{
		return await validator.ValidateAsync(new CertificateValidationContext(presented, CertificateUsage.ServerAuthentication) { HostName = hostName, StapledOcspResponse = stapledOcspResponse, TimeProvider = new FixedTimeProvider(time ?? Now) });
	}

	internal static async Task<CertificateValidationResult> Validate(TrustAnchor[] trustAnchors, Certificate[] presented, ICertificateDataRetriever? retriever = null)
	{
		using TrustAnchorCertificateValidator validator = new(trustAnchors, SignatureKey.ImportSubjectPublicKeyInfo) { Retriever = retriever };
		return await Validate(validator, presented);
	}

	// MTCCertificationAuthority (App. A of the draft): the signature algorithm of the CA, and the serial numbers of every log; or NULL, which is not one.
	internal static CertificateExtension AuthorityExtension(bool critical = true, bool isValid = true)
	{
		byte[] value = isValid ? Sequence(Sequence(Oid("1.2.840.10045.4.3.2")), RsaTestUtils.Integer(1UL << 48), RsaTestUtils.Integer(ulong.MaxValue)) : [0x05, 0x00];
		return new CertificateExtension("1.3.6.1.5.5.7.1.38", critical, value);
	}
}
