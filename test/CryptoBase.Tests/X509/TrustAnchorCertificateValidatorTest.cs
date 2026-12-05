using CryptoBase.Abstractions.Signatures;
using CryptoBase.Rsa;
using CryptoBase.Signatures;
using CryptoBase.Signatures.Ecdsa;
using CryptoBase.Signatures.EdDsa;
using CryptoBase.Signatures.MLDsa;
using CryptoBase.SM2;
using CryptoBase.Tests.Rsa;
using CryptoBase.X509;
using System.Formats.Asn1;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using static CryptoBase.Tests.TestUtils;
using static CryptoBase.Tests.X509.TestPki;
using static CryptoBase.Tests.X509.X509TestUtils;

namespace CryptoBase.Tests.X509;

public class TrustAnchorCertificateValidatorTest
{
	[Test]
	public async Task ValidatesAPathToATrustAnchor()
	{
		using Authority root = Authority.CreateRoot();
		using Authority intermediate = root.CreateIntermediate();
		Certificate leaf = intermediate.IssueLeaf();
		Certificate direct = root.IssueLeaf();

		CertificateValidationResult result = await Validate([root.Certificate], [leaf, intermediate.Certificate], hostName: "example.com");

		using (Assert.Multiple())
		{
			await AssertValid(result, leaf, intermediate.Certificate, root.Certificate);
			await Assert.That(result.Message).IsNull();
			await AssertValid(await Validate([root.Certificate], [direct]), direct, root.Certificate);
		}
	}

	// RFC 5280, Sec. 6.1.1: the trust anchor's key is trusted, so its own signature is not verified, and a peer's certificate that is a trust anchor needs no issuer.
	[Test]
	public async Task TrustsTheKeysOfTheTrustAnchorsWithoutTheirSignatures()
	{
		using EcdsaP256 key = EcdsaP256.GenerateKey();
		Certificate pinned = SelfSigned(key, SignatureAlgorithm.EcdsaSha256, "CN=Pinned", new CertificateExtension("2.5.29.17", false, SubjectAlternativeName("example.com").RawData), BasicConstraints(true), KeyUsage(X509KeyUsageFlags.DigitalSignature));
		Certificate broken = WithBrokenSignature(pinned);
		using Authority root = Authority.CreateRoot();
		Certificate brokenRoot = WithBrokenSignature(root.Certificate);
		Certificate leaf = root.IssueLeaf();

		using (Assert.Multiple())
		{
			await AssertValid(await Validate([pinned], [pinned], hostName: "example.com"), pinned);
			await AssertValid(await Validate([broken], [broken], hostName: "example.com"), broken);
			await AssertValid(await Validate([brokenRoot], [leaf]), leaf, brokenRoot);
		}
	}

	[Test]
	public async Task ReportsAPathWhoseIssuerIsMissing()
	{
		using Authority root = Authority.CreateRoot();
		using Authority intermediate = root.CreateIntermediate();
		Certificate leaf = intermediate.IssueLeaf();

		await AssertInvalid(await Validate([root.Certificate], [leaf]), [CertificateValidationError.UntrustedRoot], CertificatePathEnd.MissingIssuer, leaf);
	}

	[Test]
	public async Task ReportsAPathToARootThatIsNotTrusted()
	{
		using Authority trusted = Authority.CreateRoot("CN=Trusted");
		using Authority other = Authority.CreateRoot("CN=Other");
		using Authority intermediate = other.CreateIntermediate();
		Certificate leaf = intermediate.IssueLeaf();
		using EcdsaP256 key = EcdsaP256.GenerateKey();
		Certificate selfSigned = SelfSigned(key, SignatureAlgorithm.EcdsaSha256, "CN=Self", new CertificateExtension("2.5.29.17", false, SubjectAlternativeName("example.com").RawData));

		using (Assert.Multiple())
		{
			await AssertInvalid(await Validate([trusted.Certificate], [leaf, other.Certificate, intermediate.Certificate]), [CertificateValidationError.UntrustedRoot], CertificatePathEnd.UntrustedRoot, leaf, intermediate.Certificate, other.Certificate);
			await AssertInvalid(await Validate([trusted.Certificate], [selfSigned]), [CertificateValidationError.UntrustedRoot], CertificatePathEnd.UntrustedRoot, selfSigned);
		}
	}

	// A path ends at a self-signed certificate only if the certificate is self-issued and its own key verifies its signature.
	// A certificate for a new key of a CA, which the old key signs, ends a path whose issuer is missing, whether it lacks key identifiers or they name the new key, as does one whose algorithm the validator does not verify.
	[Test]
	public async Task EndsAtASelfSignedCertificateOnlyIfItsOwnKeyVerifiesIt()
	{
		using Authority trusted = Authority.CreateRoot("CN=Trusted");
		using EcdsaP256 oldKey = EcdsaP256.GenerateKey();
		using EcdsaP256 newKey = EcdsaP256.GenerateKey();
		byte[] name = Name("CN=Rollover");
		byte[] newKeyInfo = ExportSubjectPublicKeyInfo(newKey);
		Template ca = new() { Subject = name, SubjectPublicKeyInfo = newKeyInfo, Extensions = [BasicConstraints(true), KeyUsage(X509KeyUsageFlags.KeyCertSign)] };
		Certificate withoutIdentifiers = Sign(ca, name, oldKey, SignatureAlgorithm.EcdsaSha256);
		Certificate withMisleadingIdentifiers = Sign(ca with { Extensions = [.. CaExtensions(newKeyInfo), AuthorityKeyIdentifier(KeyIdentifierOf(newKeyInfo))] }, name, oldKey, SignatureAlgorithm.EcdsaSha256);
		Certificate unsupported = Sign(ca, name, Sequence(Oid("1.3.101.113"), [0x05, 0x00]), static _ => new byte[114]);
		Certificate selfSigned = Sign(ca, name, newKey, SignatureAlgorithm.EcdsaSha256);
		Certificate leaf = Sign(new Template { Subject = Name("CN=Leaf"), SubjectPublicKeyInfo = ExportSubjectPublicKeyInfo(EcdsaP256.GenerateKey()), Extensions = [SubjectAlternativeNames("example.com")] }, name, newKey, SignatureAlgorithm.EcdsaSha256);

		using (Assert.Multiple())
		{
			await AssertInvalid(await Validate([trusted.Certificate], [leaf, withoutIdentifiers]), [CertificateValidationError.UntrustedRoot], CertificatePathEnd.MissingIssuer, leaf, withoutIdentifiers);
			await AssertInvalid(await Validate([trusted.Certificate], [leaf, withMisleadingIdentifiers]), [CertificateValidationError.UntrustedRoot], CertificatePathEnd.MissingIssuer, leaf, withMisleadingIdentifiers);
			await AssertInvalid(await Validate([trusted.Certificate], [leaf, unsupported]), [CertificateValidationError.UnsupportedAlgorithm, CertificateValidationError.UntrustedRoot], CertificatePathEnd.MissingIssuer, leaf, unsupported);
			await AssertInvalid(await Validate([trusted.Certificate], [leaf, selfSigned]), [CertificateValidationError.UntrustedRoot], CertificatePathEnd.UntrustedRoot, leaf, selfSigned);

			// The peer's certificate alone.
			await AssertInvalid(await Validate([trusted.Certificate], [withoutIdentifiers]), [CertificateValidationError.UntrustedRoot], CertificatePathEnd.MissingIssuer, withoutIdentifiers);
			await AssertInvalid(await Validate([trusted.Certificate], [selfSigned]), [CertificateValidationError.UntrustedRoot], CertificatePathEnd.UntrustedRoot, selfSigned);
		}
	}

	// The check of whether the certificate that ends a path is self-signed counts as no candidate, as it verifies each certificate at most once: the failing candidates and the two of the path take every candidate, and the path still ends at the self-signed certificate.
	[Test]
	public async Task DoesNotCountTheCheckOfASelfSignatureAsACandidate()
	{
		using Authority trusted = Authority.CreateRoot("CN=Trusted");
		using Authority untrusted = Authority.CreateRoot("CN=Untrusted");
		using Authority intermediate = untrusted.CreateIntermediate();
		using Authority nowhere = Authority.CreateRoot("CN=Nowhere");

		// Without an authority key identifier, the peer's certificate takes its candidates in the order given: expired certificates for the intermediate CA's key, whose issuer is missing, before the intermediate CA.
		Certificate leaf = intermediate.IssueLeaf(extensions: [SubjectAlternativeNames("example.com")]);
		byte[] keyInfo = intermediate.Certificate.PublicKeyInfo.Encoded.ToArray();
		Certificate[] failing = [.. Enumerable.Range(0, CertificatePathSearch.MaxCandidates - 2).Select(i => nowhere.Issue(new Template { SerialNumber = [(byte)(i + 2)], Subject = intermediate.Name, SubjectPublicKeyInfo = keyInfo, NotBefore = Now.AddDays(-2), NotAfter = Now.AddDays(-1), Extensions = CaExtensions(keyInfo) }))];

		CertificateValidationResult result = await Validate([trusted.Certificate], [leaf, .. failing, intermediate.Certificate, untrusted.Certificate]);

		await AssertInvalid(result, [CertificateValidationError.UntrustedRoot], CertificatePathEnd.UntrustedRoot, leaf, intermediate.Certificate, untrusted.Certificate);
	}

	// The search ends paths at each problem it meets, and reports the one that reaches a trust anchor, here through an expired intermediate certificate, rather than one that ends earlier.
	[Test]
	public async Task ReportsTheBestPathWithItsErrors()
	{
		using Authority root = Authority.CreateRoot();
		using Authority expired = root.CreateIntermediate(notBefore: Now.AddDays(-30), notAfter: Now.AddDays(-1));
		Certificate leaf = expired.IssueLeaf();
		using Authority stranger = Authority.CreateRoot("CN=Stranger");
		using Authority dangling = stranger.CreateIntermediate(subject: expired.Name);
		Certificate unsigned = Authority.CreateRoot().IssueLeaf();
		// Two certificates for one CA key, both expired, one also for the wrong usage.
		using Authority onlyExpired = root.CreateIntermediate("CN=Two paths", notAfter: Now.AddDays(-1));
		Certificate wrongUsage = root.Issue(new Template
		{
			Subject = onlyExpired.Name,
			SubjectPublicKeyInfo = onlyExpired.Certificate.PublicKeyInfo.Encoded.ToArray(),
			NotAfter = Now.AddDays(-1),
			Extensions = [.. CaExtensions(onlyExpired.Certificate.PublicKeyInfo.Encoded.Span), ExtendedKeyUsage(CodeSigningOid)]
		});
		Certificate twoPaths = onlyExpired.IssueLeaf();

		using (Assert.Multiple())
		{
			await AssertInvalid(await Validate([root.Certificate], [leaf, dangling.Certificate, expired.Certificate]), [CertificateValidationError.Expired], CertificatePathEnd.TrustAnchor, leaf, expired.Certificate, root.Certificate);
			await AssertInvalid(await Validate([root.Certificate], [ReissuedBy(unsigned, root)]), [CertificateValidationError.InvalidSignature], CertificatePathEnd.TrustAnchor, null, root.Certificate);

			// Both paths reach the trust anchor; the one with fewer errors is reported, whatever the order of the candidates.
			await AssertInvalid(await Validate([root.Certificate], [twoPaths, wrongUsage, onlyExpired.Certificate]), [CertificateValidationError.Expired], CertificatePathEnd.TrustAnchor, twoPaths, onlyExpired.Certificate, root.Certificate);
			await AssertInvalid(await Validate([root.Certificate], [twoPaths, onlyExpired.Certificate, wrongUsage]), [CertificateValidationError.Expired], CertificatePathEnd.TrustAnchor, twoPaths, onlyExpired.Certificate, root.Certificate);
		}
	}

	// RFC 5280, Sec. 6.1.3 (a)(2), at the time truncated to the second, with both ends included.
	[Test]
	public async Task ChecksTheValidityPeriodToTheSecond()
	{
		DateTimeOffset notBefore = Now.AddDays(-1);
		DateTimeOffset notAfter = Now.AddDays(1);
		using Authority root = Authority.CreateRoot(notBefore: Now.AddDays(-2), notAfter: Now.AddDays(2));
		Certificate leaf = root.IssueLeaf(notBefore: notBefore, notAfter: notAfter);
		using Authority expiredRoot = Authority.CreateRoot("CN=Expired", notBefore: Now.AddDays(-2), notAfter: Now.AddDays(-1));
		Certificate leafOfExpiredRoot = expiredRoot.IssueLeaf();

		using (Assert.Multiple())
		{
			await AssertInvalid(await Validate([expiredRoot.Certificate], [leafOfExpiredRoot]), [CertificateValidationError.Expired], CertificatePathEnd.TrustAnchor, leafOfExpiredRoot, expiredRoot.Certificate);
			await AssertValid(await Validate([root.Certificate], [leaf], time: notBefore), leaf, root.Certificate);
			await AssertValid(await Validate([root.Certificate], [leaf], time: notAfter), leaf, root.Certificate);
			await AssertValid(await Validate([root.Certificate], [leaf], time: notAfter.AddTicks(TimeSpan.TicksPerSecond - 1)), leaf, root.Certificate);
			await AssertInvalid(await Validate([root.Certificate], [leaf], time: notAfter.AddSeconds(1)), [CertificateValidationError.Expired], CertificatePathEnd.TrustAnchor, leaf, root.Certificate);
			await AssertInvalid(await Validate([root.Certificate], [leaf], time: notBefore.AddTicks(-1)), [CertificateValidationError.Expired], CertificatePathEnd.TrustAnchor, leaf, root.Certificate);
			await AssertInvalid(await Validate([root.Certificate], [leaf], time: Now.AddDays(3)), [CertificateValidationError.Expired], CertificatePathEnd.TrustAnchor, leaf, root.Certificate);
		}
	}

	[Test]
	public async Task BuildsThePathWhateverTheOrderOfTheCertificates()
	{
		using Authority root = Authority.CreateRoot();
		using Authority first = root.CreateIntermediate("CN=First");
		using Authority second = first.CreateIntermediate("CN=Second");
		Certificate leaf = second.IssueLeaf();
		Certificate copyOfRoot = Certificate.Decode(root.Certificate.Encoded.Span);
		using Authority unrelated = Authority.CreateRoot("CN=Unrelated");

		await AssertValid(await Validate([unrelated.Certificate, root.Certificate], [leaf, copyOfRoot, first.Certificate, unrelated.Certificate, second.Certificate, leaf]), leaf, second.Certificate, first.Certificate, root.Certificate);
	}

	// A cross-certificate that leads nowhere gives way to the one that leads to the trust anchor.
	[Test]
	public async Task BacktracksPastIssuersThatFail()
	{
		using Authority root = Authority.CreateRoot();
		using Authority old = Authority.CreateRoot("CN=Old root");
		using Authority intermediate = root.CreateIntermediate();
		Certificate crossCertificate = Issue(intermediate, old.Key, old.Name);
		Certificate constrained = Issue(intermediate, root.Key, root.Name, NameConstraints(null, [DnsName("example.com")]));
		Certificate leaf = intermediate.IssueLeaf();

		using (Assert.Multiple())
		{
			await AssertValid(await Validate([root.Certificate], [leaf, crossCertificate, old.Certificate, intermediate.Certificate]), leaf, intermediate.Certificate, root.Certificate);
			await AssertValid(await Validate([root.Certificate], [leaf, constrained, intermediate.Certificate]), leaf, intermediate.Certificate, root.Certificate);
		}
	}

	// RFC 5280, Sec. 4.2.1.1: the candidate whose subject key identifier matches the authority key identifier comes first, so a single verification finds the issuer.
	// Both intermediates have the same default name.
	[Test]
	public async Task TriesTheIssuerThatTheKeyIdentifierNamesFirst()
	{
		using Authority root = Authority.CreateRoot();
		using Authority decoy = root.CreateIntermediate();
		using Authority intermediate = root.CreateIntermediate();
		Certificate leaf = intermediate.IssueLeaf();
		Certificate withoutIdentifier = intermediate.IssueLeaf(extensions: [SubjectAlternativeNames("example.com")]);
		KeyLog identified = new();
		KeyLog unidentified = new();

		using (Assert.Multiple())
		{
			await AssertValid(await Validate([root.Certificate], [leaf, decoy.Certificate, intermediate.Certificate], log: identified), leaf, intermediate.Certificate, root.Certificate);
			await Assert.That(identified.Verifications).IsEqualTo(2);
			await AssertValid(await Validate([root.Certificate], [withoutIdentifier, decoy.Certificate, intermediate.Certificate], log: unidentified), withoutIdentifier, intermediate.Certificate, root.Certificate);
			await Assert.That(unidentified.Verifications).IsEqualTo(3);
		}
	}

	[Test]
	public async Task DoesNotFollowCycles()
	{
		using Authority root = Authority.CreateRoot();
		using EcdsaP256 firstKey = EcdsaP256.GenerateKey();
		using EcdsaP256 secondKey = EcdsaP256.GenerateKey();
		byte[] firstName = Name("CN=First");
		byte[] secondName = Name("CN=Second");
		Certificate first = Sign(new Template { Subject = firstName, SubjectPublicKeyInfo = ExportSubjectPublicKeyInfo(firstKey), Extensions = CaExtensions(ExportSubjectPublicKeyInfo(firstKey)) }, secondName, secondKey, SignatureAlgorithm.EcdsaSha256);
		Certificate second = Sign(new Template { Subject = secondName, SubjectPublicKeyInfo = ExportSubjectPublicKeyInfo(secondKey), Extensions = CaExtensions(ExportSubjectPublicKeyInfo(secondKey)) }, firstName, firstKey, SignatureAlgorithm.EcdsaSha256);
		Certificate leaf = Sign(new Template { Subject = Name("CN=Leaf"), SubjectPublicKeyInfo = ExportSubjectPublicKeyInfo(EcdsaP256.GenerateKey()), Extensions = [SubjectAlternativeNames("example.com")] }, firstName, firstKey, SignatureAlgorithm.EcdsaSha256);
		KeyLog log = new();

		CertificateValidationResult result = await Validate([root.Certificate], [leaf, first, second], log: log);

		using (Assert.Multiple())
		{
			await AssertInvalid(result, [CertificateValidationError.UntrustedRoot], CertificatePathEnd.MissingIssuer, leaf, first, second);
			await Assert.That(log.Verifications).IsLessThanOrEqualTo(4);
		}
	}

	// RFC 5280, Sec. 6.1.4 (k): whatever its version, an intermediate certificate must be a CA certificate.
	[Test]
	public async Task RequiresIntermediateCertificatesToBeCertificateAuthorities()
	{
		using Authority root = Authority.CreateRoot();

		foreach ((string name, CertificateExtension[] extensions, int version) in ((string, CertificateExtension[], int)[])
		[
			("no basic constraints", [KeyUsage(X509KeyUsageFlags.KeyCertSign)], 3),
			("cA false", [BasicConstraints(false), KeyUsage(X509KeyUsageFlags.KeyCertSign)], 3),
			("version 1", [], 1)
		])
		{
			using EcdsaP256 key = EcdsaP256.GenerateKey();
			byte[] subject = Name("CN=Intermediate");
			Certificate intermediate = root.Issue(new Template { Version = version, Subject = subject, SubjectPublicKeyInfo = ExportSubjectPublicKeyInfo(key), Extensions = extensions });
			Certificate leaf = Sign(new Template { Subject = Name("CN=Leaf"), SubjectPublicKeyInfo = ExportSubjectPublicKeyInfo(EcdsaP256.GenerateKey()), Extensions = [SubjectAlternativeNames("example.com")] }, subject, key, SignatureAlgorithm.EcdsaSha256);

			await AssertInvalid(await Validate([root.Certificate], [leaf, intermediate]), [CertificateValidationError.NotValidForUsage], CertificatePathEnd.TrustAnchor, name, [leaf, intermediate, root.Certificate]);
		}
	}

	// Any certificate may be a trust anchor, a version 1 certificate included, but one that has basic constraints must assert cA; the extension need not be critical.
	[Test]
	public async Task AcceptsTrustAnchorsWithoutBasicConstraints()
	{
		using EcdsaP256 key = EcdsaP256.GenerateKey();
		byte[] name = Name("CN=Anchor");
		byte[] subjectPublicKeyInfo = ExportSubjectPublicKeyInfo(key);
		Certificate version1 = Sign(new Template { Version = 1, Subject = name, SubjectPublicKeyInfo = subjectPublicKeyInfo }, name, key, SignatureAlgorithm.EcdsaSha256);
		Certificate nonCritical = Sign(new Template { Subject = name, SubjectPublicKeyInfo = subjectPublicKeyInfo, Extensions = [BasicConstraints(true, critical: false)] }, name, key, SignatureAlgorithm.EcdsaSha256);
		Certificate notCa = Sign(new Template { Subject = name, SubjectPublicKeyInfo = subjectPublicKeyInfo, Extensions = [BasicConstraints(false)] }, name, key, SignatureAlgorithm.EcdsaSha256);
		Certificate leaf = Sign(new Template { Subject = Name("CN=Leaf"), SubjectPublicKeyInfo = ExportSubjectPublicKeyInfo(EcdsaP256.GenerateKey()), Extensions = [SubjectAlternativeNames("example.com")] }, name, key, SignatureAlgorithm.EcdsaSha256);

		using (Assert.Multiple())
		{
			await AssertValid(await Validate([version1], [leaf]), leaf, version1);
			await AssertValid(await Validate([nonCritical], [leaf]), leaf, nonCritical);
			await AssertInvalid(await Validate([notCa], [leaf]), [CertificateValidationError.NotValidForUsage], CertificatePathEnd.TrustAnchor, leaf, notCa);
		}
	}

	// RFC 5280 allows a CA certificate at the end of a path, so the peer's certificate may assert cA and keyCertSign; its key usage is the caller's to check.
	[Test]
	public async Task LeavesTheConstraintsOfThePeersCertificateToItsUse()
	{
		using Authority root = Authority.CreateRoot();
		Certificate ca = root.IssueLeaf(more: [BasicConstraints(true, 0), KeyUsage(X509KeyUsageFlags.KeyCertSign)]);
		Certificate encipherment = root.IssueLeaf(more: [KeyUsage(X509KeyUsageFlags.KeyEncipherment)]);

		using (Assert.Multiple())
		{
			await AssertValid(await Validate([root.Certificate], [ca]), ca, root.Certificate);
			await AssertValid(await Validate([root.Certificate], [encipherment]), encipherment, root.Certificate);
		}
	}

	// RFC 5280, Sec. 6.1.4 (l) and (m): pathLenConstraint counts the intermediate certificates below that are not self-issued, the trust anchor's as well.
	[Test]
	public async Task EnforcesPathLengthConstraints()
	{
		using Authority root = Authority.CreateRoot();
		using Authority none = root.CreateIntermediate("CN=Zero", CaExtensionsOf(0));
		using Authority below = none.CreateIntermediate("CN=Below");
		Certificate leaf = below.IssueLeaf();
		using Authority one = root.CreateIntermediate("CN=One", CaExtensionsOf(1));
		using Authority belowOne = one.CreateIntermediate("CN=Below");
		Certificate leafOfOne = belowOne.IssueLeaf();

		// A self-issued certificate below the one with pathLenConstraint 0, as for a key rollover, does not count.
		using Authority rollover = none.CreateIntermediate(subject: none.Name);
		Certificate leafOfRollover = rollover.IssueLeaf();

		using Authority anchor = Authority.CreateRoot("CN=Anchor", CaExtensionsOf(0));
		using Authority belowAnchor = anchor.CreateIntermediate();
		Certificate leafOfAnchor = belowAnchor.IssueLeaf();

		using (Assert.Multiple())
		{
			await AssertInvalid(await Validate([root.Certificate], [leaf, below.Certificate, none.Certificate]), [CertificateValidationError.NotValidForUsage], CertificatePathEnd.TrustAnchor, leaf, below.Certificate, none.Certificate, root.Certificate);
			await AssertValid(await Validate([root.Certificate], [leafOfOne, belowOne.Certificate, one.Certificate]), leafOfOne, belowOne.Certificate, one.Certificate, root.Certificate);
			await AssertValid(await Validate([root.Certificate], [leafOfRollover, rollover.Certificate, none.Certificate]), leafOfRollover, rollover.Certificate, none.Certificate, root.Certificate);
			await AssertInvalid(await Validate([anchor.Certificate], [leafOfAnchor, belowAnchor.Certificate]), [CertificateValidationError.NotValidForUsage], CertificatePathEnd.TrustAnchor, leafOfAnchor, belowAnchor.Certificate, anchor.Certificate);
			await AssertValid(await Validate([anchor.Certificate], [anchor.IssueLeaf()]), null, anchor.Certificate);
		}
	}

	[Test]
	public async Task MaxPathLengthBoundsTheIntermediateCertificates()
	{
		using Authority root = Authority.CreateRoot();
		List<Authority> chain = [root];

		for (int i = 0; i < 9; ++i)
		{
			chain.Add(chain[^1].CreateIntermediate($"CN=Intermediate {i}"));
		}

		Certificate[] intermediates = [.. chain.Skip(1).Select(static authority => authority.Certificate)];
		Certificate nine = chain[^1].IssueLeaf();
		Certificate eight = chain[^2].IssueLeaf();
		Certificate direct = root.IssueLeaf();
		using Authority rollover = chain[1].CreateIntermediate(subject: chain[1].Name);
		Certificate leafOfRollover = rollover.IssueLeaf();

		try
		{
			using (Assert.Multiple())
			{
				await Assert.That((await Validate([root.Certificate], [eight, .. intermediates])).IsValid).IsTrue();
				await AssertInvalid(await Validate([root.Certificate], [nine, .. intermediates]), [CertificateValidationError.NotValidForUsage], CertificatePathEnd.TrustAnchor, [nine, .. intermediates.Reverse(), root.Certificate]);
				await Assert.That((await Validate([root.Certificate], [nine, .. intermediates], maxPathLength: 9)).IsValid).IsTrue();
				await AssertValid(await Validate([root.Certificate], [direct], maxPathLength: 0), direct, root.Certificate);
				await AssertInvalid(await Validate([root.Certificate], [chain[1].IssueLeaf(), chain[1].Certificate], maxPathLength: 0), [CertificateValidationError.NotValidForUsage], CertificatePathEnd.TrustAnchor, null, chain[1].Certificate, root.Certificate);
				await AssertValid(await Validate([root.Certificate], [leafOfRollover, rollover.Certificate, chain[1].Certificate], maxPathLength: 1), leafOfRollover, rollover.Certificate, chain[1].Certificate, root.Certificate);
				await Assert.That(() => new TrustAnchorCertificateValidator([root.Certificate], SignatureKey.ImportSubjectPublicKeyInfo) { MaxPathLength = -1 }).ThrowsExactly<ArgumentOutOfRangeException>();
			}
		}
		finally
		{
			foreach (Authority authority in chain.Skip(1))
			{
				authority.Dispose();
			}
		}
	}

	// Self-issued certificates do not count, so zero allows one that rolls over the key of the trust anchor between it and the peer's certificate.
	[Test]
	public async Task MaxPathLengthOfZeroAllowsSelfIssuedIntermediateCertificates()
	{
		using Authority root = Authority.CreateRoot();
		using Authority rollover = root.CreateIntermediate(subject: root.Name);
		Certificate leaf = rollover.IssueLeaf();

		await AssertValid(await Validate([root.Certificate], [leaf, rollover.Certificate], maxPathLength: 0), leaf, rollover.Certificate, root.Certificate);
	}

	// RFC 5280, Sec. 6.1: a certificate is self-issued if its subject and issuer match by the rules of Sec. 7.1, so that the certificate of a new key of a CA that now encodes its name in another string type or case does not count against pathLenConstraint or MaxPathLength.
	// Names that the exact comparison cannot find the same, as they differ in the case of a letter beyond ASCII, still count.
	[Test]
	public async Task TakesACertificateWhoseNamesMatchAsSelfIssued()
	{
		using Authority root = Authority.CreateRoot();
		using Authority zero = root.CreateIntermediate(extensions: CaExtensionsOf(0), subject: CommonName(PrintableStringTag, "Zero"));
		using Authority reencoded = zero.CreateIntermediate(subject: CommonName(Utf8StringTag, "Zero"));
		Certificate leafOfReencoded = reencoded.IssueLeaf();
		using Authority recased = zero.CreateIntermediate(subject: CommonName(PrintableStringTag, "  ZERO "));
		Certificate leafOfRecased = recased.IssueLeaf();
		using Authority accented = root.CreateIntermediate(extensions: CaExtensionsOf(0), subject: CommonName(Utf8StringTag, "Zéro"));
		using Authority otherCase = accented.CreateIntermediate(subject: CommonName(Utf8StringTag, "ZÉRO"));
		Certificate leafOfOtherCase = otherCase.IssueLeaf();
		using Authority rollover = root.CreateIntermediate(subject: CommonName(Utf8StringTag, "ROOT"));
		Certificate leafOfRollover = rollover.IssueLeaf();

		using (Assert.Multiple())
		{
			await AssertValid(await Validate([root.Certificate], [leafOfReencoded, reencoded.Certificate, zero.Certificate]), leafOfReencoded, reencoded.Certificate, zero.Certificate, root.Certificate);
			await AssertValid(await Validate([root.Certificate], [leafOfRecased, recased.Certificate, zero.Certificate]), leafOfRecased, recased.Certificate, zero.Certificate, root.Certificate);
			await AssertInvalid(await Validate([root.Certificate], [leafOfOtherCase, otherCase.Certificate, accented.Certificate]), [CertificateValidationError.NotValidForUsage], CertificatePathEnd.TrustAnchor, leafOfOtherCase, otherCase.Certificate, accented.Certificate, root.Certificate);
			await AssertValid(await Validate([root.Certificate], [leafOfRollover, rollover.Certificate], maxPathLength: 0), leafOfRollover, rollover.Certificate, root.Certificate);
		}
	}

	// A certificate whose names match by Sec. 7.1 and whose own key verifies its signature is self-signed, and ends a path at a root that is not trusted;
	// one whose names the exact comparison cannot find the same ends a path whose issuer is missing.
	[Test]
	public async Task EndsAtASelfSignedCertificateWhoseNamesMatch()
	{
		using Authority trusted = Authority.CreateRoot("CN=Trusted");
		using EcdsaP256 key = EcdsaP256.GenerateKey();
		Template template = new() { Subject = CommonName(PrintableStringTag, "Self"), SubjectPublicKeyInfo = ExportSubjectPublicKeyInfo(key), Extensions = [SubjectAlternativeNames("example.com")] };
		Certificate reencoded = Sign(template, CommonName(Utf8StringTag, "SELF"), key, SignatureAlgorithm.EcdsaSha256);
		Certificate accented = Sign(template with { Subject = CommonName(Utf8StringTag, "Sélf") }, CommonName(Utf8StringTag, "SÉLF"), key, SignatureAlgorithm.EcdsaSha256);

		using (Assert.Multiple())
		{
			await AssertInvalid(await Validate([trusted.Certificate], [reencoded]), [CertificateValidationError.UntrustedRoot], CertificatePathEnd.UntrustedRoot, reencoded);
			await AssertInvalid(await Validate([trusted.Certificate], [accented]), [CertificateValidationError.UntrustedRoot], CertificatePathEnd.MissingIssuer, accented);
		}
	}

	// RFC 5280, Sec. 6.1.4 (n), for the trust anchor as well.
	[Test]
	public async Task RequiresKeyCertSignOfIssuers()
	{
		using Authority root = Authority.CreateRoot();
		using Authority intermediate = root.CreateIntermediate(extensions: [BasicConstraints(true), KeyUsage(X509KeyUsageFlags.DigitalSignature)]);
		Certificate leaf = intermediate.IssueLeaf();
		using Authority anchor = Authority.CreateRoot("CN=Anchor", [BasicConstraints(true), KeyUsage(X509KeyUsageFlags.CrlSign)]);
		Certificate leafOfAnchor = anchor.IssueLeaf();

		using (Assert.Multiple())
		{
			await AssertInvalid(await Validate([root.Certificate], [leaf, intermediate.Certificate]), [CertificateValidationError.NotValidForUsage], CertificatePathEnd.TrustAnchor, leaf, intermediate.Certificate, root.Certificate);
			await AssertInvalid(await Validate([anchor.Certificate], [leafOfAnchor]), [CertificateValidationError.NotValidForUsage], CertificatePathEnd.TrustAnchor, leafOfAnchor, anchor.Certificate);
		}
	}

	// RFC 5280, Sec. 4.2.1.12: the peer's certificate needs the usage itself, anyExtendedKeyUsage standing for it only in S/MIME (RFC 8550, Sec. 4.4.4); a CA may have either; an empty extension is malformed.
	[Test]
	[Arguments(new[] { ServerAuthenticationOid }, CertificateUsage.ServerAuthentication, null, null)]
	[Arguments(new string[0], CertificateUsage.ServerAuthentication, null, null)]
	[Arguments(new[] { ClientAuthenticationOid, ServerAuthenticationOid }, CertificateUsage.ClientAuthentication, null, null)]
	[Arguments(new[] { ClientAuthenticationOid }, CertificateUsage.ServerAuthentication, null, CertificateValidationError.NotValidForUsage)]
	[Arguments(new[] { AnyExtendedKeyUsageOid }, CertificateUsage.ServerAuthentication, null, CertificateValidationError.NotValidForUsage)]
	[Arguments(new[] { ServerAuthenticationOid }, CertificateUsage.ServerAuthentication, new[] { AnyExtendedKeyUsageOid }, null)]
	[Arguments(new[] { ServerAuthenticationOid }, CertificateUsage.ServerAuthentication, new[] { ServerAuthenticationOid, CodeSigningOid }, null)]
	[Arguments(new[] { ServerAuthenticationOid }, CertificateUsage.ServerAuthentication, new[] { ClientAuthenticationOid }, CertificateValidationError.NotValidForUsage)]
	[Arguments(new[] { ClientAuthenticationOid }, CertificateUsage.ClientAuthentication, new[] { ServerAuthenticationOid }, CertificateValidationError.NotValidForUsage)]
	[Arguments(new[] { EmailProtectionOid }, CertificateUsage.EmailProtection, null, null)]
	[Arguments(new[] { AnyExtendedKeyUsageOid }, CertificateUsage.EmailProtection, null, null)]
	[Arguments(new[] { ServerAuthenticationOid }, CertificateUsage.EmailProtection, null, CertificateValidationError.NotValidForUsage)]
	[Arguments(new[] { EmailProtectionOid }, CertificateUsage.EmailProtection, new[] { ServerAuthenticationOid }, CertificateValidationError.NotValidForUsage)]
	public async Task ChecksTheExtendedKeyUsage(string[] leafPurposes, CertificateUsage usage, string[]? caPurposes, CertificateValidationError? error)
	{
		using Authority root = Authority.CreateRoot();
		using Authority intermediate = root.CreateIntermediate(more: caPurposes is null ? [] : [ExtendedKeyUsage(caPurposes)]);
		Certificate leaf = intermediate.IssueLeaf(more: leafPurposes.Length is 0 ? [] : [ExtendedKeyUsage(leafPurposes)]);

		CertificateValidationResult result = await Validate([root.Certificate], [leaf, intermediate.Certificate], usage);

		if (error is { } expected)
		{
			await AssertInvalid(result, [expected], CertificatePathEnd.TrustAnchor, leaf, intermediate.Certificate, root.Certificate);
		}
		else
		{
			await AssertValid(result, leaf, intermediate.Certificate, root.Certificate);
		}
	}

	// A key purpose that CertificateUsage does not name, here code signing, is held to RFC 5280, Sec. 4.2.1.12, alone: the purpose or anyExtendedKeyUsage, in the peer's certificate as in a CA's, or no extension.
	[Test]
	[Arguments(new[] { CodeSigningOid }, null, null)]
	[Arguments(new string[0], null, null)]
	[Arguments(new[] { ServerAuthenticationOid, CodeSigningOid }, null, null)]
	[Arguments(new[] { AnyExtendedKeyUsageOid }, null, null)]
	[Arguments(new[] { ServerAuthenticationOid }, null, CertificateValidationError.NotValidForUsage)]
	[Arguments(new[] { CodeSigningOid }, new[] { AnyExtendedKeyUsageOid }, null)]
	[Arguments(new[] { CodeSigningOid }, new[] { ServerAuthenticationOid, CodeSigningOid }, null)]
	[Arguments(new[] { CodeSigningOid }, new[] { ServerAuthenticationOid }, CertificateValidationError.NotValidForUsage)]
	public async Task ChecksTheExtendedKeyUsageOfAnotherKeyPurpose(string[] leafPurposes, string[]? caPurposes, CertificateValidationError? error)
	{
		using Authority root = Authority.CreateRoot();
		using Authority intermediate = root.CreateIntermediate(more: caPurposes is null ? [] : [ExtendedKeyUsage(caPurposes)]);
		Certificate leaf = intermediate.IssueLeaf(more: leafPurposes.Length is 0 ? [] : [ExtendedKeyUsage(leafPurposes)]);
		using TrustAnchorCertificateValidator validator = new([root.Certificate], SignatureKey.ImportSubjectPublicKeyInfo);

		CertificateValidationResult result = await validator.ValidateAsync(new CertificateValidationContext([leaf, intermediate.Certificate], CodeSigningOid));

		if (error is { } expected)
		{
			await AssertInvalid(result, [expected], CertificatePathEnd.TrustAnchor, leaf, intermediate.Certificate, root.Certificate);
		}
		else
		{
			await AssertValid(result, leaf, intermediate.Certificate, root.Certificate);
		}
	}

	// Such a context takes a host name or a mail address, which the validator checks as for the usages that have them.
	[Test]
	[Arguments("example.com", null, true)]
	[Arguments(null, "alice@example.com", true)]
	[Arguments("example.org", null, false)]
	[Arguments(null, "bob@example.com", false)]
	public async Task ChecksTheIdentityOfAnotherKeyPurpose(string? hostName, string? emailAddress, bool matches)
	{
		using Authority root = Authority.CreateRoot();
		Certificate leaf = root.IssueLeaf(extensions: [SubjectAlternativeNames(false, Tlv(0x82, "example.com"u8.ToArray()), Rfc822Name("alice@example.com"))]);
		using TrustAnchorCertificateValidator validator = new([root.Certificate], SignatureKey.ImportSubjectPublicKeyInfo);

		CertificateValidationResult result = await validator.ValidateAsync(new CertificateValidationContext([leaf], CodeSigningOid) { HostName = hostName, EmailAddress = emailAddress });

		if (matches)
		{
			await AssertValid(result, leaf, root.Certificate);
		}
		else
		{
			await AssertInvalid(result, [CertificateValidationError.NameMismatch], CertificatePathEnd.TrustAnchor, leaf, root.Certificate);
		}
	}

	[Test]
	public async Task ChecksTheExtendedKeyUsageOfTheTrustAnchor()
	{
		using Authority server = Authority.CreateRoot("CN=Server", more: [ExtendedKeyUsage(ServerAuthenticationOid)]);
		using Authority code = Authority.CreateRoot("CN=Code", more: [ExtendedKeyUsage(CodeSigningOid)]);
		Certificate empty = code.IssueLeaf(more: [new CertificateExtension("2.5.29.37", false, Sequence())]);

		using (Assert.Multiple())
		{
			await Assert.That((await Validate([server.Certificate], [server.IssueLeaf()])).IsValid).IsTrue();
			await AssertInvalid(await Validate([code.Certificate], [code.IssueLeaf()]), [CertificateValidationError.NotValidForUsage], CertificatePathEnd.TrustAnchor, null, code.Certificate);
			await AssertInvalid(await Validate([code.Certificate], [empty]), [CertificateValidationError.Malformed, CertificateValidationError.NotValidForUsage], CertificatePathEnd.TrustAnchor, empty, code.Certificate);
		}
	}

	// RFC 5280, Sec. 4.2: a critical extension that the validator does not process fails the path, wherever it is in the path; one in a certificate off the path does not.
	// Certificate policies extensions are processed.
	[Test]
	public async Task RefusesCriticalExtensionsThatItDoesNotProcess()
	{
		CertificateExtension unknown = new("1.3.6.1.4.1.55738.666.1", true, [0x05, 0x00]);
		CertificateExtension policies = new(CertificatePoliciesOid, true, Sequence(Sequence(Oid("2.5.29.32.0"))));
		using Authority root = Authority.CreateRoot();
		using Authority criticalRoot = Authority.CreateRoot("CN=Critical", more: [unknown]);
		using Authority intermediate = root.CreateIntermediate(more: [unknown]);
		using Authority plain = root.CreateIntermediate("CN=Plain");
		using Authority unrelated = root.CreateIntermediate("CN=Unrelated", more: [unknown]);
		Certificate unknownLeaf = root.IssueLeaf(more: [unknown]);
		Certificate policyLeaf = root.IssueLeaf(more: [policies]);
		Certificate nonCriticalLeaf = root.IssueLeaf(more: [new CertificateExtension("1.3.6.1.4.1.55738.666.1", false, [0x05, 0x00]), new CertificateExtension(CertificatePoliciesOid, false, policies.Value.Span)]);
		Certificate leafOfIntermediate = intermediate.IssueLeaf();
		Certificate leafOfCriticalRoot = criticalRoot.IssueLeaf();
		Certificate leafOfPlain = plain.IssueLeaf();

		using (Assert.Multiple())
		{
			await AssertInvalid(await Validate([root.Certificate], [unknownLeaf]), [CertificateValidationError.NotValidForUsage], CertificatePathEnd.TrustAnchor, unknownLeaf, root.Certificate);
			await AssertValid(await Validate([root.Certificate], [policyLeaf]), policyLeaf, root.Certificate);
			await AssertInvalid(await Validate([root.Certificate], [leafOfIntermediate, intermediate.Certificate]), [CertificateValidationError.NotValidForUsage], CertificatePathEnd.TrustAnchor, leafOfIntermediate, intermediate.Certificate, root.Certificate);
			await AssertInvalid(await Validate([criticalRoot.Certificate], [leafOfCriticalRoot]), [CertificateValidationError.NotValidForUsage], CertificatePathEnd.TrustAnchor, leafOfCriticalRoot, criticalRoot.Certificate);
			await AssertValid(await Validate([root.Certificate], [nonCriticalLeaf]), nonCriticalLeaf, root.Certificate);
			await AssertValid(await Validate([root.Certificate], [leafOfPlain, unrelated.Certificate, plain.Certificate]), leafOfPlain, plain.Certificate, root.Certificate);
		}
	}

	// RFC 5280, Secs. 4.2.1.1 and 4.2.1.2: the key identifier extensions must not be critical; and every extension that the validator reads must decode.
	[Test]
	public async Task RequiresTheExtensionsToBeWellFormed()
	{
		using Authority root = Authority.CreateRoot();
		using Authority badConstraints = root.CreateIntermediate("CN=Bad", [new CertificateExtension("2.5.29.19", true, [0x30, 0x03, 0x01, 0x01, 0x00]), KeyUsage(X509KeyUsageFlags.KeyCertSign)]);
		Certificate leafOfBad = badConstraints.IssueLeaf();
		using Authority badAnchor = Authority.CreateRoot("CN=Bad anchor", more: [new CertificateExtension("2.5.29.35", false, [0x04, 0x00])]);
		Certificate leafOfBadAnchor = badAnchor.IssueLeaf();

		foreach ((string name, CertificateExtension extension) in ((string, CertificateExtension)[])
		[
			("critical authority key identifier", AuthorityKeyIdentifier(root.KeyIdentifier, critical: true)),
			("critical subject key identifier", SubjectKeyIdentifier([1, 2, 3], critical: true)),
			("subject key identifier that is not an OCTET STRING", new CertificateExtension("2.5.29.14", false, [0x05, 0x00])),
			("subject alternative name that does not decode", new CertificateExtension("2.5.29.17", false, "example.com"u8))
		])
		{
			Certificate leaf = root.IssueLeaf(extensions: [extension]);
			await AssertInvalid(await Validate([root.Certificate], [leaf]), [CertificateValidationError.Malformed], CertificatePathEnd.TrustAnchor, name, [leaf, root.Certificate]);
		}

		using (Assert.Multiple())
		{
			await AssertInvalid(await Validate([root.Certificate], [leafOfBad, badConstraints.Certificate]), [CertificateValidationError.Malformed], CertificatePathEnd.TrustAnchor, leafOfBad, badConstraints.Certificate, root.Certificate);
			await AssertInvalid(await Validate([badAnchor.Certificate], [leafOfBadAnchor]), [CertificateValidationError.Malformed], CertificatePathEnd.TrustAnchor, leafOfBadAnchor, badAnchor.Certificate);
		}
	}

	// RFC 5280, Sec. 4.1.2.4: an empty issuer name links to nothing, even to a CA with an empty subject.
	[Test]
	public async Task RefusesAnEmptyIssuerName()
	{
		using EcdsaP256 key = EcdsaP256.GenerateKey();
		byte[] empty = [0x30, 0x00];
		Certificate anchor = Sign(new Template { Subject = empty, SubjectPublicKeyInfo = ExportSubjectPublicKeyInfo(key), Extensions = CaExtensions(ExportSubjectPublicKeyInfo(key)) }, Name("CN=Somebody"), key, SignatureAlgorithm.EcdsaSha256);
		Certificate leaf = Sign(new Template { Subject = Name("CN=Leaf"), SubjectPublicKeyInfo = ExportSubjectPublicKeyInfo(EcdsaP256.GenerateKey()), Extensions = [SubjectAlternativeNames("example.com")] }, empty, key, SignatureAlgorithm.EcdsaSha256);

		await AssertInvalid(await Validate([anchor], [leaf]), [CertificateValidationError.Malformed], CertificatePathEnd.TrustAnchor, leaf, anchor);
	}

	// RFC 9525: the subject alternative names identify the host, never the common name.
	[Test]
	public async Task ChecksTheHostName()
	{
		using Authority root = Authority.CreateRoot();
		Certificate leaf = root.IssueLeaf(extensions: [SubjectAlternativeNames("example.com", "192.0.2.1")]);
		Certificate commonName = root.IssueLeaf("CN=example.com", []);
		Certificate malformed = root.IssueLeaf(extensions: [new CertificateExtension("2.5.29.17", false, [0x30, 0x03, 0x82, 0x01, 0xFF])]);

		using (Assert.Multiple())
		{
			await AssertValid(await Validate([root.Certificate], [leaf], hostName: "EXAMPLE.com."), leaf, root.Certificate);
			await AssertValid(await Validate([root.Certificate], [leaf], hostName: "192.0.2.1"), leaf, root.Certificate);
			await AssertInvalid(await Validate([root.Certificate], [leaf], hostName: "other.example"), [CertificateValidationError.NameMismatch], CertificatePathEnd.TrustAnchor, leaf, root.Certificate);
			await AssertInvalid(await Validate([root.Certificate], [leaf], hostName: "127.1"), [CertificateValidationError.NameMismatch], CertificatePathEnd.TrustAnchor, leaf, root.Certificate);
			await AssertInvalid(await Validate([root.Certificate], [commonName], hostName: "example.com"), [CertificateValidationError.NameMismatch], CertificatePathEnd.TrustAnchor, commonName, root.Certificate);
			await AssertInvalid(await Validate([root.Certificate], [malformed], hostName: "example.com"), [CertificateValidationError.Malformed], CertificatePathEnd.TrustAnchor, malformed, root.Certificate);
			await AssertValid(await Validate([root.Certificate], [commonName]), commonName, root.Certificate);
		}
	}

	// RFC 8550, Sec. 3: an rfc822Name, an SmtpUTF8Mailbox or an emailAddress attribute of the subject names the address.
	[Test]
	public async Task ChecksTheMailAddress()
	{
		using Authority root = Authority.CreateRoot();
		Certificate leaf = root.IssueLeaf(extensions: [new CertificateExtension("2.5.29.17", false, GeneralNames(Rfc822Name("alice@example.com"), SmtpUtf8Mailbox("üser@xn--bcher-kva.example")))]);
		Certificate subject = root.IssueLeaf("E=carol@example.com, CN=Carol", []);
		Certificate malformed = root.IssueLeaf(extensions: [new CertificateExtension("2.5.29.17", false, [0x30, 0x03, 0x81, 0x01, 0xFF])]);

		using (Assert.Multiple())
		{
			foreach (string address in (string[])["alice@EXAMPLE.com", "üser@bücher.example"])
			{
				await AssertValid(await Validate([root.Certificate], [leaf], CertificateUsage.EmailProtection, emailAddress: address), leaf, root.Certificate);
			}

			await AssertValid(await Validate([root.Certificate], [subject], CertificateUsage.EmailProtection, emailAddress: "carol@example.com"), subject, root.Certificate);
			await AssertInvalid(await Validate([root.Certificate], [leaf], CertificateUsage.EmailProtection, emailAddress: "Alice@example.com"), [CertificateValidationError.NameMismatch], CertificatePathEnd.TrustAnchor, leaf, root.Certificate);
			await AssertInvalid(await Validate([root.Certificate], [leaf], CertificateUsage.EmailProtection, emailAddress: "alice"), [CertificateValidationError.NameMismatch], CertificatePathEnd.TrustAnchor, leaf, root.Certificate);
			await AssertInvalid(await Validate([root.Certificate], [malformed], CertificateUsage.EmailProtection, emailAddress: "alice@example.com"), [CertificateValidationError.Malformed], CertificatePathEnd.TrustAnchor, malformed, root.Certificate);
		}
	}

	// Text that the peer controls reaches the message with its control characters, line and paragraph separators and unpaired surrogates written as \uXXXX, so that the message is one line that any encoding can write:
	// the subject of a certificate, here with a common name of each string type that can hold such characters, a DNS name that name constraints cannot check, and a host name that is not one.
	[Test]
	public async Task EscapesTextOfThePeerInTheMessage()
	{
		using Authority root = Authority.CreateRoot();
		using Authority constrained = Authority.CreateRoot("CN=Constrained", more: [NameConstraints([DnsName("example.com")])]);
		Certificate badDnsName = constrained.IssueLeaf(extensions: [SubjectAlternativeNames(false, DnsName("a\nb.example.com"))]);
		Certificate leaf = root.IssueLeaf();

		using (Assert.Multiple())
		{
			foreach ((string type, byte[] commonName) in ((string, byte[])[])
			[
				("UniversalString", Tlv(0x1C, [0x00, 0x00, 0xD8, 0x00])),
				("BMPString", Tlv(0x1E, [0x00, 0x61, 0xDC, 0x00, 0x00, 0x0A])),
				("UTF8String", Tlv(0x0C, System.Text.Encoding.UTF8.GetBytes("line\nbreak\r\u0085\u2028\u2029\u0000")))
			])
			{
				Certificate expired = root.Issue(new Template { Subject = Sequence(Tlv(0x31, Sequence(Oid("2.5.4.3"), commonName))), SubjectPublicKeyInfo = ExportSubjectPublicKeyInfo(EcdsaP256.GenerateKey()), NotBefore = Now.AddDays(-2), NotAfter = Now.AddDays(-1), Extensions = [SubjectAlternativeNames("example.com")] });
				CertificateValidationResult result = await Validate([root.Certificate], [expired]);

				await AssertInvalid(result, [CertificateValidationError.Expired], CertificatePathEnd.TrustAnchor, type, [expired, root.Certificate]);
				await AssertOneEncodableLine(result.Message, type);
			}

			CertificateValidationResult dnsName = await Validate([constrained.Certificate], [badDnsName]);
			await AssertInvalid(dnsName, [CertificateValidationError.Malformed], CertificatePathEnd.TrustAnchor, badDnsName, constrained.Certificate);
			await Assert.That(dnsName.Message).Contains("\"a\\u000Ab.example.com\"");
			await AssertOneEncodableLine(dnsName.Message, "DNS name");

			CertificateValidationResult hostName = await Validate([root.Certificate], [leaf], hostName: "bad\u2028host\uD800");
			await AssertInvalid(hostName, [CertificateValidationError.NameMismatch], CertificatePathEnd.TrustAnchor, leaf, root.Certificate);
			await Assert.That(hostName.Message).Contains("bad\\u2028host\\uD800");
			await AssertOneEncodableLine(hostName.Message, "host name");
		}
	}

	// A surrogate pair stays as it is, and only the braces of a format string are doubled; text without such characters is returned as it is.
	[Test]
	public async Task EscapesTextForMessages()
	{
		const string plain = "CN=Example, O=\"Quoted\"";

		using (Assert.Multiple())
		{
			await Assert.That(PathProblem.EscapeText("a\nb\uD800c\u2029\uD83D\uDE00\uDC00\u007F\uD83D")).IsEqualTo("a\\u000Ab\\uD800c\\u2029\uD83D\uDE00\\uDC00\\u007F\\uD83D");
			await Assert.That(PathProblem.Escape("{0}\t}")).IsEqualTo("{{0}}\\u0009}}");
			await Assert.That(PathProblem.EscapeText(plain)).IsSameReferenceAs(plain);
		}
	}

	// An importer without RSA leaves RSA keys to PlatformRsaKey; RSASSA-PKCS1-v1_5 and RSASSA-PSS verify.
	[Test]
	[Arguments(SignatureAlgorithm.RsaPkcs1Sha256)]
	[Arguments(SignatureAlgorithm.RsaPssSha384)]
	public async Task VerifiesRsaSignaturesWithoutAnRsaImporter(SignatureAlgorithm algorithm)
	{
		using Authority root = RsaRoot(2048, algorithm);
		using Authority intermediate = root.CreateIntermediate();
		Certificate leaf = intermediate.IssueLeaf();
		Certificate tampered = Tamper(leaf);

		using (Assert.Multiple())
		{
			await Assert.That(() => ImportWithoutRsa(root.Certificate.PublicKeyInfo.Encoded.Span)).ThrowsExactly<NotSupportedException>();
			await AssertValid(await Validate([root.Certificate], [leaf, intermediate.Certificate], importPublicKey: ImportWithoutRsa), leaf, intermediate.Certificate, root.Certificate);
			await AssertInvalid(await Validate([root.Certificate], [ReissuedBy(Tamper(intermediate.Certificate), root)], importPublicKey: ImportWithoutRsa), [CertificateValidationError.InvalidSignature], CertificatePathEnd.TrustAnchor, null, root.Certificate);
			await AssertInvalid(await Validate([root.Certificate], [tampered, intermediate.Certificate], importPublicKey: ImportWithoutRsa), [CertificateValidationError.InvalidSignature], CertificatePathEnd.TrustAnchor, tampered, intermediate.Certificate, root.Certificate);
		}
	}

	// Paths of RSA CAs, whose keys are rsaEncryption or id-RSASSA-PSS, without parameters or with those of one hash: RsaKey, which SignatureKey imports, and PlatformRsaKey, to which an importer without RSA leaves them, give the same results.
	// The keys of a CA also sign the certificates below with an algorithm that their AlgorithmIdentifier does not allow, which fails the path.
	[Test]
	[Arguments(false, null, SignatureAlgorithm.RsaPkcs1Sha256, null)]
	[Arguments(false, null, SignatureAlgorithm.RsaPkcs1Sha512, null)]
	[Arguments(false, null, SignatureAlgorithm.RsaPssSha384, null)]
	[Arguments(true, null, SignatureAlgorithm.RsaPssSha512, SignatureAlgorithm.RsaPkcs1Sha512)]
	[Arguments(true, Sha256Oid, SignatureAlgorithm.RsaPssSha256, SignatureAlgorithm.RsaPssSha384)]
	public async Task RsaKeyAndPlatformRsaKeyValidateAlike(bool rsassaPss, string? hash, SignatureAlgorithm algorithm, SignatureAlgorithm? refused)
	{
		byte[] identifier = (rsassaPss, hash) switch
		{
			(false, _) => RsaTestUtils.RsaEncryption,
			(true, null) => RsassaPssIdentifier(withParameters: false),
			(true, { } name) => RsassaPssIdentifier(hash: name, maskHash: name)
		};

		using RsaKey rootKey = ImportRsaKey(RsaTestUtils.Pkcs8PrivateKey(), identifier);
		using RsaKey intermediateKey = ImportRsaKey(RsaTestUtils.OtherKey2048, identifier);
		using EcdsaP256 leafKey = EcdsaP256.GenerateKey();
		byte[] rootName = Name("CN=RSA root");
		byte[] intermediateName = Name("CN=RSA intermediate");
		byte[] rootPublicKey = ExportSubjectPublicKeyInfo(rootKey);
		byte[] intermediatePublicKey = ExportSubjectPublicKeyInfo(intermediateKey);
		Certificate root = Sign(new Template { Subject = rootName, SubjectPublicKeyInfo = rootPublicKey, Extensions = CaExtensions(rootPublicKey) }, rootName, rootKey, algorithm);
		Certificate intermediate = Sign(new Template { Subject = intermediateName, SubjectPublicKeyInfo = intermediatePublicKey, Extensions = [.. CaExtensions(intermediatePublicKey), AuthorityKeyIdentifier(KeyIdentifierOf(rootPublicKey))] }, rootName, rootKey, algorithm);
		Template leafTemplate = new() { Subject = Name("CN=Leaf"), SubjectPublicKeyInfo = ExportSubjectPublicKeyInfo(leafKey), Extensions = [SubjectAlternativeNames("example.com"), AuthorityKeyIdentifier(KeyIdentifierOf(intermediatePublicKey))] };
		Certificate leaf = Sign(leafTemplate, intermediateName, intermediateKey, algorithm);
		List<(string Case, Certificate[] Presented, CertificateValidationError[] Errors)> cases =
		[
			("valid", [leaf, intermediate], []),
			("leaf tampered", [Tamper(leaf), intermediate], [CertificateValidationError.InvalidSignature]),
			("intermediate tampered", [leaf, Tamper(intermediate)], [CertificateValidationError.InvalidSignature])
		];

		if (refused is { } other)
		{
			// The same private key with rsaEncryption makes a valid signature of the algorithm that the CA's key refuses.
			using RsaKey unrestricted = ImportRsaKey(RsaTestUtils.OtherKey2048, RsaTestUtils.RsaEncryption);
			cases.Add(("refused algorithm", [Sign(leafTemplate, intermediateName, unrestricted, other), intermediate], [CertificateValidationError.InvalidSignature]));
		}

		int rsaKeys = 0;

		using (Assert.Multiple())
		{
			await Assert.That(() => ImportWithoutRsa(rootPublicKey)).ThrowsExactly<NotSupportedException>();

			foreach ((string @case, Certificate[] presented, CertificateValidationError[] errors) in cases)
			{
				CertificateValidationResult core = await Validate([root], presented, hostName: "example.com", importPublicKey: ImportCountingRsaKeys);
				CertificateValidationResult platform = await Validate([root], presented, hostName: "example.com", importPublicKey: ImportWithoutRsa);

				await Assert.That(core.Errors).IsEquivalentTo(errors, CollectionOrdering.Matching).Because($"{@case}: {core.Message}");
				await Assert.That(platform.Errors).IsEquivalentTo(core.Errors, CollectionOrdering.Matching).Because($"{@case}: {platform.Message}");
				await Assert.That(platform.PathEnd).IsEqualTo(core.PathEnd).Because(@case);
				await Assert.That(platform.Path.Select(static certificate => Convert.ToHexString(certificate.Encoded.Span))).IsEquivalentTo(core.Path.Select(static certificate => Convert.ToHexString(certificate.Encoded.Span)), CollectionOrdering.Matching).Because(@case);
				await Assert.That(platform.Message).IsEqualTo(core.Message).Because(@case);
			}

			// SignatureKey imported the keys of the root and of the intermediate as RsaKey.
			await Assert.That(rsaKeys).IsGreaterThanOrEqualTo(2);
		}

		ISignatureKey ImportCountingRsaKeys(ReadOnlySpan<byte> subjectPublicKeyInfo)
		{
			ISignatureKey key = SignatureKey.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo);

			if (key is RsaKey)
			{
				Interlocked.Increment(ref rsaKeys);
			}

			return key;
		}
	}

	// The keys that the importer supports it imports, RSA included; the fallback is only for RSA keys that it does not.
	[Test]
	public async Task ImportsKeysWithTheImporter()
	{
		using Authority root = RsaRoot(2048, SignatureAlgorithm.RsaPssSha256);
		Certificate leaf = root.IssueLeaf();
		KeyLog log = new();
		using Authority ecRoot = Authority.CreateRoot();
		Certificate leafOfEcRoot = ecRoot.IssueLeaf();

		using (Assert.Multiple())
		{
			await AssertValid(await Validate([root.Certificate], [leaf], log: log), leaf, root.Certificate);
			await Assert.That(log.Verifications).IsEqualTo(1);
			await AssertInvalid(await Validate([ecRoot.Certificate], [leafOfEcRoot], importPublicKey: static _ => throw new NotSupportedException("No EC.")), [CertificateValidationError.UnsupportedAlgorithm], CertificatePathEnd.TrustAnchor, leafOfEcRoot, ecRoot.Certificate);
			await AssertInvalid(await Validate([ecRoot.Certificate], [leafOfEcRoot], importPublicKey: static _ => throw new ArgumentException("Bad key.")), [CertificateValidationError.Malformed], CertificatePathEnd.TrustAnchor, leafOfEcRoot, ecRoot.Certificate);
			await Assert.That(() => new TrustAnchorCertificateValidator([ecRoot.Certificate], static _ => null!)).ThrowsExactly<InvalidOperationException>();
		}
	}

	// MD2, MD4 and MD5 are forbidden, and SHA-1, SHA-224 and DSA refused, as WeakAlgorithm, as is id-RSASSA-PSS whose parameters, here NULL, do not decode;
	// algorithms that are not known are unsupported, as are id-Ed25519 and id-Ed448 with parameters, which RFC 8410, Sec. 6, forbids.
	// A trust anchor's own signature does not count.
	[Test]
	[Arguments("1.2.840.113549.1.1.10", true, CertificateValidationError.WeakAlgorithm)]
	[Arguments("1.2.840.113549.1.1.4", true, CertificateValidationError.WeakAlgorithm)]
	[Arguments("1.2.840.113549.1.1.2", true, CertificateValidationError.WeakAlgorithm)]
	[Arguments("1.3.14.7.2.3.1", true, CertificateValidationError.WeakAlgorithm)]
	[Arguments("1.2.840.113549.1.1.5", true, CertificateValidationError.WeakAlgorithm)]
	[Arguments("1.2.840.113549.1.1.14", true, CertificateValidationError.WeakAlgorithm)]
	[Arguments("1.3.14.3.2.29", true, CertificateValidationError.WeakAlgorithm)]
	[Arguments("1.2.840.10045.4.1", false, CertificateValidationError.WeakAlgorithm)]
	[Arguments("1.2.840.10045.4.3.1", false, CertificateValidationError.WeakAlgorithm)]
	[Arguments("1.2.840.10040.4.3", false, CertificateValidationError.WeakAlgorithm)]
	[Arguments("2.16.840.1.101.3.4.3.2", false, CertificateValidationError.WeakAlgorithm)]
	[Arguments("1.2.840.113549.1.1.10", false, CertificateValidationError.WeakAlgorithm)]
	[Arguments("2.16.840.1.101.3.4.3.10", false, CertificateValidationError.UnsupportedAlgorithm)]
	[Arguments("1.3.101.112", true, CertificateValidationError.UnsupportedAlgorithm)]
	[Arguments("1.3.101.113", true, CertificateValidationError.UnsupportedAlgorithm)]
	public async Task RefusesSignatureAlgorithmsThatItDoesNotVerify(string oid, bool nullParameters, CertificateValidationError error)
	{
		using Authority root = Authority.CreateRoot();
		byte[] identifier = Sequence([Oid(oid), .. nullParameters ? (byte[][])[[0x05, 0x00]] : []]);
		Certificate leaf = Sign(new Template { Subject = Name("CN=Leaf"), SubjectPublicKeyInfo = ExportSubjectPublicKeyInfo(EcdsaP256.GenerateKey()), Extensions = [SubjectAlternativeNames("example.com")] }, root.Name, identifier, static _ => new byte[64]);
		using EcdsaP256 anchorKey = EcdsaP256.GenerateKey();
		byte[] anchorName = Name("CN=Weak anchor");
		Certificate weakAnchor = Sign(new Template { Subject = anchorName, SubjectPublicKeyInfo = ExportSubjectPublicKeyInfo(anchorKey), Extensions = CaExtensions(ExportSubjectPublicKeyInfo(anchorKey)) }, anchorName, identifier, static _ => new byte[64]);
		Certificate leafOfWeakAnchor = Sign(new Template { Subject = Name("CN=Leaf"), SubjectPublicKeyInfo = ExportSubjectPublicKeyInfo(EcdsaP256.GenerateKey()), Extensions = [SubjectAlternativeNames("example.com")] }, anchorName, anchorKey, SignatureAlgorithm.EcdsaSha256);

		using (Assert.Multiple())
		{
			await AssertInvalid(await Validate([root.Certificate], [leaf]), [error], CertificatePathEnd.TrustAnchor, leaf, root.Certificate);
			await AssertValid(await Validate([weakAnchor], [leafOfWeakAnchor]), leafOfWeakAnchor, weakAnchor);
		}
	}

	// RSASSA-PSS whose hash or MGF1 hash is SHA-1 or SHA-224 is weak; with SHA-256 but another salt length, unsupported.
	// One whose hash is SHA-0, the OIW's sha, is forbidden, and so WeakAlgorithm too.
	[Test]
	[Arguments(Sha256Oid, Sha256Oid, 32, null)]
	[Arguments("1.3.14.3.2.26", "1.3.14.3.2.26", 20, CertificateValidationError.WeakAlgorithm)]
	[Arguments(Sha256Oid, "2.16.840.1.101.3.4.2.4", 32, CertificateValidationError.WeakAlgorithm)]
	[Arguments(null, null, null, CertificateValidationError.WeakAlgorithm)]
	[Arguments("1.3.14.3.2.18", Sha256Oid, 32, CertificateValidationError.WeakAlgorithm)]
	[Arguments(Sha256Oid, Sha256Oid, 20, CertificateValidationError.UnsupportedAlgorithm)]
	public async Task ClassifiesRsassaPssParameters(string? hash, string? maskHash, int? saltLength, CertificateValidationError? error)
	{
		using Authority root = RsaRoot(2048, SignatureAlgorithm.RsaPssSha256);
		Certificate valid = root.IssueLeaf();
		byte[] identifier = RsassaPssIdentifier(hash: hash, maskHash: maskHash, saltLength: saltLength);
		Certificate leaf = Sign(new Template { Subject = Name("CN=Leaf"), SubjectPublicKeyInfo = valid.PublicKeyInfo.Encoded.ToArray(), Extensions = [SubjectAlternativeNames("example.com")] }, root.Name, identifier, tbs => Signatures.SignatureTestUtils.Sign(root.Key, SignatureAlgorithm.RsaPssSha256, tbs));

		CertificateValidationResult result = await Validate([root.Certificate], [leaf]);

		if (error is { } expected)
		{
			await AssertInvalid(result, [expected], CertificatePathEnd.TrustAnchor, leaf, root.Certificate);
		}
		else
		{
			await AssertValid(result, leaf, root.Certificate);
		}
	}

	// ecdsa-with-Specified (ANSI X9.62) by the hash that its parameters name, which another validator might verify with MD5 or SHA-1:
	// MD5 and SHA-1 are refused as WeakAlgorithm, as are parameters that do not decode; with SHA-256, which the package does not verify in this form, it is unsupported.
	[Test]
	public async Task ClassifiesEcdsaWithSpecifiedByItsHash()
	{
		const string ecdsaWithSpecifiedOid = "1.2.840.10045.4.3";
		using Authority root = Authority.CreateRoot();

		// MD5, SHA-1, no parameters, NULL parameters, and SHA-256.
		(byte[] Identifier, CertificateValidationError Error)[] cases =
		[
			(Sequence(Oid(ecdsaWithSpecifiedOid), Sequence(Oid("1.2.840.113549.2.5"), [0x05, 0x00])), CertificateValidationError.WeakAlgorithm),
			(Sequence(Oid(ecdsaWithSpecifiedOid), Sequence(Oid("1.3.14.3.2.26"))), CertificateValidationError.WeakAlgorithm),
			(Sequence(Oid(ecdsaWithSpecifiedOid)), CertificateValidationError.WeakAlgorithm),
			(Sequence(Oid(ecdsaWithSpecifiedOid), [0x05, 0x00]), CertificateValidationError.WeakAlgorithm),
			(Sequence(Oid(ecdsaWithSpecifiedOid), Sequence(Oid(Sha256Oid), [0x05, 0x00])), CertificateValidationError.UnsupportedAlgorithm)
		];

		using (Assert.Multiple())
		{
			foreach ((byte[] identifier, CertificateValidationError error) in cases)
			{
				using EcdsaP256 leafKey = EcdsaP256.GenerateKey();
				Certificate leaf = Sign(new Template { Subject = Name("CN=Leaf"), SubjectPublicKeyInfo = ExportSubjectPublicKeyInfo(leafKey), Extensions = [SubjectAlternativeNames("example.com")] }, root.Name, identifier, static _ => new byte[64]);

				await AssertInvalid(await Validate([root.Certificate], [leaf]), [error], CertificatePathEnd.TrustAnchor, leaf, root.Certificate);
			}
		}
	}

	// RFC 9881: an ML-DSA-44 root signs for an ML-DSA-44 leaf.
	[Test]
	public async Task VerifiesMLDsaChains()
	{
		using MLDsa44 rootKey = MLDsa44.GenerateKey();
		using MLDsa44 leafKey = MLDsa44.GenerateKey();
		byte[] name = Name("CN=ML-DSA root");
		Certificate root = Sign(new Template { Subject = name, SubjectPublicKeyInfo = ExportSubjectPublicKeyInfo(rootKey), Extensions = CaExtensions(ExportSubjectPublicKeyInfo(rootKey)) }, name, rootKey, SignatureAlgorithm.MLDsa44);
		Certificate leaf = Sign(new Template { Subject = Name("CN=Leaf"), SubjectPublicKeyInfo = ExportSubjectPublicKeyInfo(leafKey), Extensions = [SubjectAlternativeNames("example.com")] }, name, rootKey, SignatureAlgorithm.MLDsa44);
		Certificate tampered = Tamper(leaf);

		using (Assert.Multiple())
		{
			await AssertValid(await Validate([root], [leaf], hostName: "example.com"), leaf, root);
			await AssertInvalid(await Validate([root], [tampered]), [CertificateValidationError.InvalidSignature], CertificatePathEnd.TrustAnchor, tampered, root);
		}
	}

	// RFC 8410: an Ed25519 root signs for an Ed25519 leaf.
	[Test]
	public async Task VerifiesEd25519Chains()
	{
		using Ed25519 rootKey = Ed25519.GenerateKey();
		using Ed25519 leafKey = Ed25519.GenerateKey();
		byte[] name = Name("CN=Ed25519 root");
		Certificate root = Sign(new Template { Subject = name, SubjectPublicKeyInfo = ExportSubjectPublicKeyInfo(rootKey), Extensions = CaExtensions(ExportSubjectPublicKeyInfo(rootKey)) }, name, rootKey, SignatureAlgorithm.Ed25519);
		Certificate leaf = Sign(new Template { Subject = Name("CN=Leaf"), SubjectPublicKeyInfo = ExportSubjectPublicKeyInfo(leafKey), Extensions = [SubjectAlternativeNames("example.com")] }, name, rootKey, SignatureAlgorithm.Ed25519);
		Certificate tampered = Tamper(leaf);
		Certificate openSslRoot = Certificate.DecodePem(OpenSslCertificates.Ed25519Root);
		Certificate openSslLeaf = Certificate.DecodePem(OpenSslCertificates.Ed25519Leaf);

		using (Assert.Multiple())
		{
			await AssertValid(await Validate([root], [leaf], hostName: "example.com"), leaf, root);
			await AssertInvalid(await Validate([root], [tampered]), [CertificateValidationError.InvalidSignature], CertificatePathEnd.TrustAnchor, tampered, root);
			await AssertValid(await Validate([openSslRoot], [openSslLeaf], hostName: "example.com", time: openSslLeaf.NotBefore), openSslLeaf, openSslRoot);
		}
	}

	[Test]
	public async Task VerifiesEd448Chains()
	{
		using Ed448 rootKey = Ed448.GenerateKey();
		using Ed448 leafKey = Ed448.GenerateKey();
		byte[] name = Name("CN=Ed448 root");
		Certificate root = Sign(new Template { Subject = name, SubjectPublicKeyInfo = ExportSubjectPublicKeyInfo(rootKey), Extensions = CaExtensions(ExportSubjectPublicKeyInfo(rootKey)) }, name, rootKey, SignatureAlgorithm.Ed448);
		Certificate leaf = Sign(new Template { Subject = Name("CN=Leaf"), SubjectPublicKeyInfo = ExportSubjectPublicKeyInfo(leafKey), Extensions = [SubjectAlternativeNames("example.com")] }, name, rootKey, SignatureAlgorithm.Ed448);
		Certificate tampered = Tamper(leaf);
		Certificate externalRoot = Certificate.DecodePem(ExternalCertificates.Ed448Root);
		Certificate externalLeaf = Certificate.DecodePem(ExternalCertificates.Ed448Leaf);

		using (Assert.Multiple())
		{
			await AssertValid(await Validate([root], [leaf], hostName: "example.com"), leaf, root);
			await AssertInvalid(await Validate([root], [tampered]), [CertificateValidationError.InvalidSignature], CertificatePathEnd.TrustAnchor, tampered, root);
			await AssertValid(await Validate([externalRoot], [externalLeaf], hostName: "example.com", time: externalLeaf.NotBefore), externalLeaf, externalRoot);
		}
	}

	// The policy on keys, for the peer's certificate and the trust anchor as well: RSA moduli of MinRsaKeySize to 16384 bits in whole bytes with exponents of at most 33 bits, and EC keys on P-256, P-384, P-521 or the curve of SM2 by name.
	[Test]
	public async Task AppliesThePolicyToTheKeys()
	{
		using Authority root = Authority.CreateRoot();
		RSAParameters rsa2048 = RsaPrivateParameters();
		using RSA rsa1024 = RSA.Create(1024);
		byte[] secp256k1 = Sequence(Sequence(Oid("1.2.840.10045.2.1"), Oid("1.3.132.0.10")), Tlv(0x03, [0x00, 0x04, .. new byte[64]]));
		byte[] explicitCurve = Sequence(Sequence(Oid("1.2.840.10045.2.1"), Sequence([0x02, 0x01, 0x01])), Tlv(0x03, [0x00, 0x04, .. new byte[64]]));
		byte[] dsa = Sequence(Sequence(Oid("1.2.840.10040.4.1"), Sequence([0x02, 0x01, 0x03], [0x02, 0x01, 0x05], [0x02, 0x01, 0x07])), Tlv(0x03, [0x00, 0x02, 0x01, 0x09]));
		// X448 with parameters, which RFC 8410 requires to be absent, so that the key is unsupported rather than one that establishes keys.
		byte[] x448 = Sequence(Sequence(Oid("1.3.101.111"), [0x05, 0x00]), Tlv(0x03, [0x00, .. new byte[56]]));
		using EcdsaP384 p384 = EcdsaP384.GenerateKey();
		using SM2Key sm2 = SM2Key.GenerateKey();

		using (Assert.Multiple())
		{
			await AssertKey(root, RsaSubjectPublicKeyInfo(rsa2048.Modulus!, rsa2048.Exponent!), null);
			await AssertKey(root, rsa1024.ExportSubjectPublicKeyInfo(), CertificateValidationError.WeakAlgorithm);
			await AssertKey(root, rsa1024.ExportSubjectPublicKeyInfo(), null, minRsaKeySize: 1024);
			await AssertKey(root, RsaSubjectPublicKeyInfo(rsa2048.Modulus!, rsa2048.Exponent!), CertificateValidationError.WeakAlgorithm, minRsaKeySize: 3072);
			await AssertKey(root, RsaSubjectPublicKeyInfo(OddInteger(2052), [0x01, 0x00, 0x01]), CertificateValidationError.WeakAlgorithm);
			await AssertKey(root, RsaSubjectPublicKeyInfo(OddInteger(16392), [0x01, 0x00, 0x01]), CertificateValidationError.WeakAlgorithm);
			await AssertKey(root, RsaSubjectPublicKeyInfo(rsa2048.Modulus!, [0x02, 0x00, 0x00, 0x00, 0x01]), CertificateValidationError.WeakAlgorithm);
			await AssertKey(root, RsaSubjectPublicKeyInfo(rsa2048.Modulus!, [0x01, 0x00, 0x00, 0x00, 0x01]), null);
			await AssertKey(root, RsaSubjectPublicKeyInfo(rsa2048.Modulus!, [0x01, 0x00, 0x00]), CertificateValidationError.Malformed);
			await AssertKey(root, secp256k1, CertificateValidationError.WeakAlgorithm);
			await AssertKey(root, explicitCurve, CertificateValidationError.UnsupportedAlgorithm);
			await AssertKey(root, dsa, CertificateValidationError.WeakAlgorithm);
			await AssertKey(root, x448, CertificateValidationError.UnsupportedAlgorithm);
			await AssertKey(root, ExportSubjectPublicKeyInfo(p384), null);
			await AssertKey(root, ExportSubjectPublicKeyInfo(sm2), null);
		}

		// A trust anchor's key counts as well, as it verifies the next certificate.
		using RSA weakRoot = RSA.Create(1024);
		using Authority weak = new(Name("CN=Weak"), new PlatformRsaKey(weakRoot), RsaSelfSigned(weakRoot), SignatureAlgorithm.RsaPkcs1Sha256);
		Certificate leafOfWeak = weak.IssueLeaf();
		await AssertInvalid(await Validate([weak.Certificate], [leafOfWeak]), [CertificateValidationError.WeakAlgorithm], CertificatePathEnd.TrustAnchor, leafOfWeak, weak.Certificate);
	}

	// IssuerKeyAlgorithms holds the keys that sign the certificates of a path, an intermediate certificate's and the trust anchor's, to its types, and not the peer's, even if the peer's certificate is a trust anchor.
	[Test]
	public async Task HoldsTheKeysOfIssuersToTheirAlgorithms()
	{
		using Authority p384 = Authority.CreateP384Root();
		using Authority p256 = Authority.CreateRoot();
		using Authority intermediate = p384.CreateIntermediate();
		Certificate leaf = p384.IssueLeaf();
		Certificate leafOfIntermediate = intermediate.IssueLeaf();
		Certificate leafOfP256 = p256.IssueLeaf();
		CertificateAlgorithmPolicy onlyP384 = new() { IssuerKeyAlgorithms = [PublicKeyAlgorithm.EcP384] };

		using (Assert.Multiple())
		{
			await AssertValid(await Validate([p384.Certificate], [leaf], algorithmPolicy: onlyP384), leaf, p384.Certificate);
			await AssertInvalid(await Validate([p384.Certificate], [leafOfIntermediate, intermediate.Certificate], algorithmPolicy: onlyP384), [CertificateValidationError.WeakAlgorithm], CertificatePathEnd.TrustAnchor, leafOfIntermediate, intermediate.Certificate, p384.Certificate);
			await AssertValid(await Validate([p384.Certificate], [leafOfIntermediate, intermediate.Certificate], algorithmPolicy: new CertificateAlgorithmPolicy { IssuerKeyAlgorithms = [PublicKeyAlgorithm.EcP256, PublicKeyAlgorithm.EcP384] }), leafOfIntermediate, intermediate.Certificate, p384.Certificate);
			await AssertInvalid(await Validate([p256.Certificate], [leafOfP256], algorithmPolicy: onlyP384), [CertificateValidationError.WeakAlgorithm], CertificatePathEnd.TrustAnchor, leafOfP256, p256.Certificate);
			await AssertValid(await Validate([p256.Certificate], [p256.Certificate], algorithmPolicy: onlyP384), p256.Certificate);
		}
	}

	// A CA that a trust anchor with a key of another type also certifies keeps its path to the trust anchor whose key is of one of the types.
	[Test]
	public async Task AnIssuerOfAnotherKeyAlgorithmGivesWayToTheNextCandidate()
	{
		using Authority p256 = Authority.CreateRoot();
		using Authority p384 = Authority.CreateP384Root();
		EcdsaP384 key = EcdsaP384.GenerateKey();
		byte[] name = Name("CN=Cross-certified");
		byte[] keyInfo = ExportSubjectPublicKeyInfo(key);
		Template ca = new() { Subject = name, SubjectPublicKeyInfo = keyInfo, Extensions = CaExtensions(keyInfo) };
		Certificate ofP256 = p256.Issue(ca);
		Certificate ofP384 = p384.Issue(ca);
		using Authority cross = new(name, key, ofP384, SignatureAlgorithm.EcdsaSha384);
		Certificate leaf = cross.IssueLeaf(extensions: [SubjectAlternativeNames("example.com")]);

		CertificateValidationResult result = await Validate([p256.Certificate, p384.Certificate], [leaf, ofP256, ofP384], algorithmPolicy: new CertificateAlgorithmPolicy { IssuerKeyAlgorithms = [PublicKeyAlgorithm.EcP384] });

		await AssertValid(result, leaf, ofP384, p384.Certificate);
	}

	// SignatureAlgorithms holds the signatures of the certificates of a path to its algorithms, the peer's and an intermediate certificate's, but not the trust anchor's own, here with SHA-256, which nothing verifies.
	[Test]
	public async Task HoldsTheSignaturesOfAPathToTheSignatureAlgorithms()
	{
		using Authority root = Authority.CreateRoot();
		using Authority intermediate = root.CreateIntermediate();
		Certificate leaf = root.WithAlgorithm(SignatureAlgorithm.EcdsaSha384).IssueLeaf();
		Certificate leafWithSha256 = root.IssueLeaf();
		Certificate leafOfIntermediate = intermediate.WithAlgorithm(SignatureAlgorithm.EcdsaSha384).IssueLeaf();
		CertificateAlgorithmPolicy onlySha384 = new() { SignatureAlgorithms = [SignatureAlgorithm.EcdsaSha384] };

		using (Assert.Multiple())
		{
			await AssertValid(await Validate([root.Certificate], [leaf], algorithmPolicy: onlySha384), leaf, root.Certificate);
			await AssertInvalid(await Validate([root.Certificate], [leafWithSha256], algorithmPolicy: onlySha384), [CertificateValidationError.WeakAlgorithm], CertificatePathEnd.TrustAnchor, leafWithSha256, root.Certificate);
			await AssertInvalid(await Validate([root.Certificate], [leafOfIntermediate, intermediate.Certificate], algorithmPolicy: onlySha384), [CertificateValidationError.WeakAlgorithm], CertificatePathEnd.TrustAnchor, leafOfIntermediate, intermediate.Certificate, root.Certificate);
			await AssertValid(await Validate([root.Certificate], [leafOfIntermediate, intermediate.Certificate], algorithmPolicy: new CertificateAlgorithmPolicy { SignatureAlgorithms = [SignatureAlgorithm.EcdsaSha256, SignatureAlgorithm.EcdsaSha384] }), leafOfIntermediate, intermediate.Certificate, root.Certificate);
		}
	}

	// A signature that the package verifies and SignatureAlgorithms alone refuse is verified all the same: a certificate that is forged too says so, and one that signs itself still ends the path as a root.
	[Test]
	public async Task ASignatureThatTheSignatureAlgorithmsRefuseIsStillVerified()
	{
		using Authority root = Authority.CreateRoot();
		using Authority untrusted = Authority.CreateRoot("CN=Untrusted");
		Certificate tampered = Tamper(root.IssueLeaf());
		CertificateAlgorithmPolicy policy = new() { SignatureAlgorithms = [SignatureAlgorithm.EcdsaSha384] };

		using (Assert.Multiple())
		{
			await AssertInvalid(await Validate([root.Certificate], [tampered], algorithmPolicy: policy), [CertificateValidationError.WeakAlgorithm, CertificateValidationError.InvalidSignature], CertificatePathEnd.TrustAnchor, tampered, root.Certificate);
			await AssertInvalid(await Validate([root.Certificate], [untrusted.Certificate], algorithmPolicy: policy), [CertificateValidationError.WeakAlgorithm, CertificateValidationError.UntrustedRoot], CertificatePathEnd.UntrustedRoot, untrusted.Certificate);
		}
	}

	// RFC 5280, Sec. 6.1.1 (d): a trust anchor that is a name and a key alone ends the paths that its key signs, whatever a certificate of the authority says, here one that has expired and names another purpose.
	// The path of the result then ends with the certificate that the anchor issued, and the result has the anchor.
	[Test]
	public async Task ATrustAnchorOfANameAndAKeyIsHeldToNothingElse()
	{
		using Authority root = Authority.CreateRoot(notBefore: Now.AddDays(-30), notAfter: Now.AddDays(-1), more: [ExtendedKeyUsage(CodeSigningOid)]);
		using Authority intermediate = root.CreateIntermediate();
		Certificate leaf = root.IssueLeaf();
		Certificate leafOfIntermediate = intermediate.IssueLeaf();
		Certificate tampered = Tamper(leaf);
		TrustAnchor anchor = new(root.Certificate.Subject.Span, root.Certificate.PublicKeyInfo);
		using TrustAnchorCertificateValidator certificates = new([root.Certificate], SignatureKey.ImportSubjectPublicKeyInfo);
		using TrustAnchorCertificateValidator anchors = new([anchor, new TrustAnchor(root.Certificate.Subject.Span, root.Certificate.PublicKeyInfo)], SignatureKey.ImportSubjectPublicKeyInfo);
		using TrustAnchorCertificateValidator p384 = new([anchor], SignatureKey.ImportSubjectPublicKeyInfo) { AlgorithmPolicy = new CertificateAlgorithmPolicy { IssuerKeyAlgorithms = [PublicKeyAlgorithm.EcP384] } };

		CertificateValidationResult ofCertificate = await certificates.ValidateAsync(Context(leaf));
		CertificateValidationResult direct = await anchors.ValidateAsync(Context(leaf));
		CertificateValidationResult longer = await anchors.ValidateAsync(Context(leafOfIntermediate, intermediate.Certificate));
		CertificateValidationResult forged = await anchors.ValidateAsync(Context(tampered));
		CertificateValidationResult presented = await anchors.ValidateAsync(Context(root.Certificate));

		// The anchor is no certificate of any time, nor one that a peer can present, not even as the validator carries it.
		Certificate early = root.IssueLeaf(notBefore: new DateTimeOffset(1955, 1, 1, 0, 0, 0, TimeSpan.Zero));
		CertificateValidationResult longAgo = await anchors.ValidateAsync(new CertificateValidationContext([early], CertificateUsage.ServerAuthentication) { TimeProvider = new FixedTimeProvider(new DateTimeOffset(1960, 1, 1, 0, 0, 0, TimeSpan.Zero)) });
		CertificateValidationResult carried = await anchors.ValidateAsync(Context(anchor.GetCarrier()));

		using (Assert.Multiple())
		{
			await AssertInvalid(ofCertificate, [CertificateValidationError.Expired, CertificateValidationError.NotValidForUsage], CertificatePathEnd.TrustAnchor, leaf, root.Certificate);
			await Assert.That(ofCertificate.TrustAnchor?.Certificate).IsSameReferenceAs(root.Certificate);
			await AssertValid(direct, leaf);
			await Assert.That(direct.TrustAnchor).IsSameReferenceAs(anchor);
			await AssertValid(longer, leafOfIntermediate, intermediate.Certificate);
			await Assert.That(longer.TrustAnchor).IsSameReferenceAs(anchor);
			await AssertInvalid(forged, [CertificateValidationError.InvalidSignature], CertificatePathEnd.TrustAnchor, tampered);
			await Assert.That(forged.TrustAnchor).IsSameReferenceAs(anchor);
			await AssertInvalid(await p384.ValidateAsync(Context(leaf)), [CertificateValidationError.WeakAlgorithm], CertificatePathEnd.TrustAnchor, leaf);
			await AssertInvalid(presented, [CertificateValidationError.Expired, CertificateValidationError.NotValidForUsage], CertificatePathEnd.TrustAnchor, root.Certificate);
			await Assert.That(presented.TrustAnchor).IsSameReferenceAs(anchor);
			await AssertValid(longAgo, early);
			await Assert.That(carried.IsValid).IsFalse();
			await Assert.That(carried.TrustAnchor).IsNull();
			await Assert.That(anchors.TrustAnchorSubjects is [var subject] && subject.Span.SequenceEqual(root.Name)).IsTrue();
			await Assert.That(p384.TrustAnchorSubjects).IsEmpty();
		}

		static CertificateValidationContext Context(params Certificate[] presented)
		{
			return new CertificateValidationContext(presented, CertificateUsage.ServerAuthentication);
		}
	}

	// The path filter of such an anchor has the path as the result has it, with the anchor.
	[Test]
	public async Task ThePathFilterIsGivenATrustAnchorOfANameAndAKey()
	{
		using Authority root = Authority.CreateRoot();
		Certificate leaf = root.IssueLeaf();
		TrustAnchor anchor = new(root.Certificate.Subject.Span, root.Certificate.PublicKeyInfo);
		List<(Certificate[] Path, TrustAnchor Anchor)> asked = [];
		using TrustAnchorCertificateValidator validator = new([anchor], SignatureKey.ImportSubjectPublicKeyInfo)
		{
			PathFilter = (_, path, trustAnchor) =>
			{
				asked.Add(([.. path], trustAnchor));
				return null;
			}
		};

		CertificateValidationResult result = await validator.ValidateAsync(new CertificateValidationContext([leaf], CertificateUsage.ServerAuthentication));

		using (Assert.Multiple())
		{
			await AssertValid(result, leaf);
			(Certificate[] path, TrustAnchor trustAnchor) = await Assert.That(asked).HasSingleItem();
			await Assert.That(path).IsEquivalentTo([leaf]);
			await Assert.That(trustAnchor).IsSameReferenceAs(anchor);
		}
	}

	// A self-signed certificate that the key of a trust anchor of its name signed is a path to that anchor, held to the checks of a peer's certificate, such as a device's whose name and key the caller trusts.
	[Test]
	public async Task ASelfSignedCertificateEndsAtATrustAnchorOfItsNameAndKey()
	{
		using Authority device = Authority.CreateRoot("CN=Device", extensions: [SubjectAlternativeNames("example.com")]);
		TrustAnchor anchor = new(device.Name, device.Certificate.PublicKeyInfo);
		using TrustAnchorCertificateValidator validator = new([anchor], SignatureKey.ImportSubjectPublicKeyInfo);

		// A certificate of the same name and key that a CA, which the anchor's key issued, issued, so that the path has two certificates and the anchor has the name and key of the first.
		using Authority deviceCa = device.CreateIntermediate("CN=Device CA");
		Certificate reissued = deviceCa.Issue(new Template { Subject = device.Name, SerialNumber = [0x05], SubjectPublicKeyInfo = device.Certificate.PublicKeyInfo.Encoded.ToArray(), Extensions = [SubjectAlternativeNames("example.com")] });

		CertificateValidationResult result = await validator.ValidateAsync(new CertificateValidationContext([device.Certificate], CertificateUsage.ServerAuthentication) { HostName = "example.com" });
		CertificateValidationResult mismatch = await validator.ValidateAsync(new CertificateValidationContext([device.Certificate], CertificateUsage.ServerAuthentication) { HostName = "other.example" });
		CertificateValidationResult longer = await validator.ValidateAsync(new CertificateValidationContext([reissued, deviceCa.Certificate], CertificateUsage.ServerAuthentication) { HostName = "example.com" });

		using (Assert.Multiple())
		{
			await AssertValid(result, device.Certificate);
			await Assert.That(result.TrustAnchor).IsSameReferenceAs(anchor);
			await AssertInvalid(mismatch, [CertificateValidationError.NameMismatch], CertificatePathEnd.TrustAnchor, device.Certificate);
			await AssertValid(longer, reissued, deviceCa.Certificate);
		}
	}

	// A CA's certificate of the name and key of a self-signed certificate of a device repeats nothing of the path, as the peer's certificate is no candidate, whether or not it names the device too.
	[Test]
	[Arguments(false)]
	[Arguments(true)]
	public async Task ASelfSignedCertificateEndsAtACrossCertificateOfItsNameAndKey(bool namesTheDevice)
	{
		using Authority trusted = Authority.CreateRoot("CN=Trusted");
		using Authority device = Authority.CreateRoot("CN=Device", extensions: [SubjectAlternativeNames("example.com")]);
		byte[] keyInfo = device.Certificate.PublicKeyInfo.Encoded.ToArray();
		CertificateExtension[] extensions = CaExtensions(keyInfo);
		Certificate cross = trusted.Issue(new Template { Subject = device.Name, SubjectPublicKeyInfo = keyInfo, Extensions = namesTheDevice ? [.. extensions, SubjectAlternativeNames("example.com")] : extensions });
		using TrustAnchorCertificateValidator validator = new([trusted.Certificate], SignatureKey.ImportSubjectPublicKeyInfo);

		CertificateValidationResult result = await validator.ValidateAsync(new CertificateValidationContext([device.Certificate, cross], CertificateUsage.ServerAuthentication) { HostName = "example.com" });

		await AssertValid(result, device.Certificate, cross, trusted.Certificate);
	}

	// Once the path filter refuses a trust anchor that is a certificate, the certificate may be an intermediate one, or the peer's, of a path to another trust anchor.
	[Test]
	public async Task TheCertificateOfATrustAnchorThatThePathFilterRefusesLeadsToAnother()
	{
		using Authority root = Authority.CreateRoot();
		using Authority intermediate = root.CreateIntermediate();
		Certificate leaf = intermediate.IssueLeaf();
		Certificate pinnedLeaf = root.IssueLeaf();
		List<Certificate[]> asked = [];
		using TrustAnchorCertificateValidator validator = new([root.Certificate, intermediate.Certificate, pinnedLeaf], SignatureKey.ImportSubjectPublicKeyInfo)
		{
			PathFilter = (_, path, anchor) =>
			{
				asked.Add([.. path]);
				return ReferenceEquals(anchor.Certificate, root.Certificate) ? null : CertificateValidationError.UntrustedRoot;
			}
		};
		using TrustAnchorCertificateValidator unfiltered = new([root.Certificate, intermediate.Certificate], SignatureKey.ImportSubjectPublicKeyInfo);

		CertificateValidationResult throughIntermediate = await validator.ValidateAsync(new CertificateValidationContext([leaf], CertificateUsage.ServerAuthentication));
		Certificate[][] askedForIntermediate = [.. asked];
		asked.Clear();
		CertificateValidationResult presented = await validator.ValidateAsync(new CertificateValidationContext([leaf, intermediate.Certificate], CertificateUsage.ServerAuthentication));
		CertificateValidationResult pinned = await validator.ValidateAsync(new CertificateValidationContext([pinnedLeaf], CertificateUsage.ServerAuthentication));

		using (Assert.Multiple())
		{
			await AssertValid(throughIntermediate, leaf, intermediate.Certificate, root.Certificate);
			await Assert.That(askedForIntermediate.Length).IsEqualTo(2);
			await Assert.That(askedForIntermediate[0]).IsEquivalentTo([leaf, intermediate.Certificate], CollectionOrdering.Matching);
			await AssertValid(presented, leaf, intermediate.Certificate, root.Certificate);
			await AssertValid(pinned, pinnedLeaf, root.Certificate);
			await AssertValid(await unfiltered.ValidateAsync(new CertificateValidationContext([leaf], CertificateUsage.ServerAuthentication)), leaf, intermediate.Certificate);
		}
	}

	// The certificate of a refused trust anchor comes after the presented certificates, even one whose subject key identifier does not match where its own does.
	[Test]
	public async Task TheCertificateOfARefusedTrustAnchorComesAfterThePresentedCertificates()
	{
		using Authority first = Authority.CreateRoot("CN=First");
		using Authority second = Authority.CreateRoot("CN=Second");
		using EcdsaP256 key = EcdsaP256.GenerateKey();
		byte[] name = Name("CN=Cross-certified");
		byte[] keyInfo = ExportSubjectPublicKeyInfo(key);
		Certificate trusted = first.Issue(new Template { Subject = name, SubjectPublicKeyInfo = keyInfo, Extensions = CaExtensions(keyInfo) });
		Certificate presented = second.Issue(new Template { Subject = name, SubjectPublicKeyInfo = keyInfo, Extensions = CaExtensionsOf(1) });
		Certificate leaf = new Authority(name, key, trusted).IssueLeaf();
		using TrustAnchorCertificateValidator validator = new([first.Certificate, second.Certificate, trusted], SignatureKey.ImportSubjectPublicKeyInfo)
		{
			PathFilter = (_, _, anchor) => ReferenceEquals(anchor.Certificate, trusted) ? CertificateValidationError.UntrustedRoot : null
		};

		CertificateValidationResult result = await validator.ValidateAsync(new CertificateValidationContext([leaf, presented], CertificateUsage.ServerAuthentication));

		await AssertValid(result, leaf, presented, second.Certificate);
	}

	[Test]
	public async Task TrustAnchorsCheckTheirArguments()
	{
		using Authority root = Authority.CreateRoot();
		SubjectPublicKeyInfo key = root.Certificate.PublicKeyInfo;
		TrustAnchor ofCertificate = new(root.Certificate);
		TrustAnchor ofName = new(root.Name, key);

		using (Assert.Multiple())
		{
			await Assert.That(ofCertificate.Certificate).IsSameReferenceAs(root.Certificate);
			await Assert.That(ofCertificate.Subject.Span.SequenceEqual(root.Name)).IsTrue();
			await Assert.That(ofCertificate.PublicKeyInfo).IsSameReferenceAs(key);
			await Assert.That(ofName.Certificate).IsNull();
			await Assert.That(ofName.Subject.Span.SequenceEqual(root.Name)).IsTrue();
			await Assert.That(ofName.PublicKeyInfo).IsSameReferenceAs(key);
			await Assert.That(() => new TrustAnchor(null!)).ThrowsExactly<ArgumentNullException>();
			await Assert.That(() => new TrustAnchor(root.Name, null!)).ThrowsExactly<ArgumentNullException>();
			await Assert.That(() => new TrustAnchor([0x30, 0x00], key)).ThrowsExactly<ArgumentException>().WithParameterName("subject");
			await Assert.That(() => new TrustAnchor([0x05, 0x00], key)).ThrowsExactly<ArgumentException>().WithParameterName("subject");
			await Assert.That(() => new TrustAnchor([.. root.Name, 0x00], key)).ThrowsExactly<ArgumentException>().WithParameterName("subject");
		}
	}

	// The path filter is asked, with the context, for each path that passes every other check, and one that it refuses gives way to the next, which a check of the path of a result could not have.
	[Test]
	public async Task APathThatThePathFilterRefusesGivesWayToTheNext()
	{
		using Authority first = Authority.CreateRoot("CN=First");
		using Authority second = Authority.CreateRoot("CN=Second");
		using Authority cross = CrossCertified(first, second, out Certificate ofFirst, out Certificate ofSecond);
		Certificate leaf = cross.IssueLeaf(extensions: [SubjectAlternativeNames("example.com")]);
		List<(CertificateValidationContext Context, Certificate[] Path)> asked = [];
		using TrustAnchorCertificateValidator validator = new([first.Certificate, second.Certificate], SignatureKey.ImportSubjectPublicKeyInfo)
		{
			PathFilter = (context, path, anchor) =>
			{
				asked.Add((context, [.. path]));
				return ReferenceEquals(anchor.Certificate, first.Certificate) ? CertificateValidationError.UntrustedRoot : null;
			}
		};
		CertificateValidationContext context = new([leaf, ofFirst, ofSecond], CertificateUsage.ServerAuthentication);

		CertificateValidationResult result = await validator.ValidateAsync(context);

		using (Assert.Multiple())
		{
			await AssertValid(result, leaf, ofSecond, second.Certificate);
			await Assert.That(asked.Count).IsEqualTo(2);
			await Assert.That(asked).All(call => call.Context == context);
			await Assert.That(asked[0].Path).IsEquivalentTo([leaf, ofFirst, first.Certificate], CollectionOrdering.Matching);
			await Assert.That(asked[^1].Path).IsEquivalentTo([leaf, ofSecond, second.Certificate], CollectionOrdering.Matching);
		}
	}

	// If the path filter refuses every path, the result reports the first with the filter's error.
	// It is asked for a peer's certificate that is a trust anchor too, and not for a peer's certificate that is unacceptable by itself.
	[Test]
	public async Task ReportsThePathThatThePathFilterRefuses()
	{
		using Authority first = Authority.CreateRoot("CN=First");
		using Authority second = Authority.CreateRoot("CN=Second");
		using Authority cross = CrossCertified(first, second, out Certificate ofFirst, out Certificate ofSecond);
		Certificate leaf = cross.IssueLeaf(extensions: [SubjectAlternativeNames("example.com")]);
		int asked = 0;
		using TrustAnchorCertificateValidator validator = new([first.Certificate, second.Certificate], SignatureKey.ImportSubjectPublicKeyInfo)
		{
			PathFilter = (_, _, _) =>
			{
				++asked;
				return CertificateValidationError.NotValidForUsage;
			}
		};
		using TrustAnchorCertificateValidator undefined = new([first.Certificate], SignatureKey.ImportSubjectPublicKeyInfo) { PathFilter = static (_, _, _) => (CertificateValidationError)99 };

		// That error promises a stapled response that the validator checks.
		using TrustAnchorCertificateValidator ignoring = new([first.Certificate], SignatureKey.ImportSubjectPublicKeyInfo) { PathFilter = static (_, _, _) => CertificateValidationError.InvalidOcspResponse };
		using TrustAnchorCertificateValidator checking = new([first.Certificate], SignatureKey.ImportSubjectPublicKeyInfo) { PathFilter = static (_, _, _) => CertificateValidationError.InvalidOcspResponse, RevocationMode = X509RevocationMode.Offline };
		CertificateValidationContext unstapled = new([first.Certificate], CertificateUsage.ServerAuthentication);
		CertificateValidationContext stapled = new([first.Certificate], CertificateUsage.ServerAuthentication) { StapledOcspResponse = (byte[])[0x01, 0x02, 0x03] };

		CertificateValidationResult refused = await validator.ValidateAsync(new CertificateValidationContext([leaf, ofFirst, ofSecond], CertificateUsage.ServerAuthentication));
		int afterRefused = asked;
		CertificateValidationResult pinned = await validator.ValidateAsync(new CertificateValidationContext([first.Certificate], CertificateUsage.ServerAuthentication));
		int afterPinned = asked;
		CertificateValidationResult mismatch = await validator.ValidateAsync(new CertificateValidationContext([leaf, ofFirst, ofSecond], CertificateUsage.ServerAuthentication) { HostName = "other.example" });
		CertificateValidationResult checkedStapled = await checking.ValidateAsync(stapled);

		using (Assert.Multiple())
		{
			await AssertInvalid(refused, [CertificateValidationError.NotValidForUsage], CertificatePathEnd.TrustAnchor, leaf, ofFirst, first.Certificate);
			await Assert.That(afterRefused).IsEqualTo(2);
			await AssertInvalid(pinned, [CertificateValidationError.NotValidForUsage], CertificatePathEnd.TrustAnchor, first.Certificate);
			await Assert.That(afterPinned).IsEqualTo(3);
			await AssertInvalid(mismatch, [CertificateValidationError.NameMismatch], CertificatePathEnd.TrustAnchor, leaf, ofFirst, first.Certificate);
			await Assert.That(asked).IsEqualTo(3);
			await Assert.That(async () => await undefined.ValidateAsync(new CertificateValidationContext([first.Certificate], CertificateUsage.ServerAuthentication))).ThrowsExactly<InvalidOperationException>();
			await Assert.That(async () => await ignoring.ValidateAsync(stapled)).ThrowsExactly<InvalidOperationException>();
			await Assert.That(async () => await checking.ValidateAsync(unstapled)).ThrowsExactly<InvalidOperationException>();
			await AssertInvalid(checkedStapled, [CertificateValidationError.InvalidOcspResponse], CertificatePathEnd.TrustAnchor, first.Certificate);
		}
	}

	// The path filter is asked before revocation is checked, and once for each path, though the search runs again after a revocation.
	// The path that it accepted, whose intermediate certificate a CRL revokes, is reported before the one that it refused.
	[Test]
	public async Task ReportsARevokedPathBeforeOneThatThePathFilterRefuses()
	{
		using Authority first = Authority.CreateRoot("CN=First");
		using Authority second = Authority.CreateRoot("CN=Second");
		using Authority cross = CrossCertified(first, second, out Certificate ofFirst, out Certificate ofSecond);
		Certificate leaf = cross.IssueLeaf(extensions: [SubjectAlternativeNames("example.com")]);
		int asked = 0;
		using TrustAnchorCertificateValidator validator = new([first.Certificate, second.Certificate], SignatureKey.ImportSubjectPublicKeyInfo)
		{
			RevocationMode = X509RevocationMode.Offline,
			RevocationLists = [TrustAnchorRetrievalTest.DecodeCrl(cross), TrustAnchorRetrievalTest.DecodeCrl(second, ofSecond)],
			PathFilter = (_, path, _) =>
			{
				++asked;
				return path[^1].Subject.Span.SequenceEqual(first.Name) ? CertificateValidationError.UntrustedRoot : null;
			}
		};

		CertificateValidationResult result = await validator.ValidateAsync(new CertificateValidationContext([leaf, ofFirst, ofSecond], CertificateUsage.ServerAuthentication));

		using (Assert.Multiple())
		{
			await AssertInvalid(result, [CertificateValidationError.Revoked], CertificatePathEnd.TrustAnchor, leaf, ofSecond, second.Certificate);
			await Assert.That(asked).IsEqualTo(2);
		}
	}

	// At most 100 candidate issuers, each a signature check, so that intermediate certificates that share a name cannot make the search work without bound.
	[Test]
	public async Task StopsAfterOneHundredCandidates()
	{
		using Authority root = Authority.CreateRoot();
		using Authority intermediate = root.CreateIntermediate();
		Certificate leaf = intermediate.IssueLeaf(extensions: [SubjectAlternativeNames("example.com")]);
		List<Certificate> decoys = [];

		for (int i = 0; i < 120; ++i)
		{
			using Authority decoy = root.CreateIntermediate();
			decoys.Add(decoy.Certificate);
		}

		KeyLog log = new();
		CertificateValidationResult stopped = await Validate([root.Certificate], [leaf, .. decoys], log: log);
		KeyLog enough = new();
		CertificateValidationResult found = await Validate([root.Certificate], [leaf, .. decoys.Take(90), intermediate.Certificate], log: enough);

		using (Assert.Multiple())
		{
			// The second search, with a limit of its own, reports a path through a decoy to the trust anchor.
			await AssertInvalid(stopped, [CertificateValidationError.InvalidSignature, CertificateValidationError.Unspecified], CertificatePathEnd.TrustAnchor, leaf, decoys[0], root.Certificate);
			await Assert.That(log.Verifications).IsLessThanOrEqualTo(2 * CertificatePathSearch.MaxCandidates);
			await Assert.That(found.IsValid).IsTrue().Because(found.Message ?? "");
		}
	}

	// Each search has limits of its own.
	// Expired certificates for the key of one intermediate CA, each the first of a path to the trust anchor, stop the first search at 101 and the second, which considers two candidates for each, at 51;
	// a limit of either adds Unspecified to the errors of the best path that the second search ended.
	[Test]
	[Arguments(1, false)]
	[Arguments(50, false)]
	[Arguments(51, true)]
	[Arguments(60, true)]
	[Arguments(99, true)]
	[Arguments(101, true)]
	public async Task ReportsTheLimitsOfBothSearches(int count, bool stopped)
	{
		using Authority root = Authority.CreateRoot();
		using EcdsaP256 key = EcdsaP256.GenerateKey();
		byte[] keyInfo = ExportSubjectPublicKeyInfo(key);
		byte[] name = Name("CN=Intermediate");
		Certificate[] expired = [.. Enumerable.Range(0, count).Select(i => root.Issue(new Template { SerialNumber = [(byte)(i + 2)], Subject = name, SubjectPublicKeyInfo = keyInfo, NotBefore = Now.AddDays(-2), NotAfter = Now.AddDays(-1), Extensions = [.. CaExtensions(keyInfo), AuthorityKeyIdentifier(root.KeyIdentifier)] }))];
		Certificate leaf = Sign(new Template { Subject = Name("CN=Leaf"), SubjectPublicKeyInfo = ExportSubjectPublicKeyInfo(EcdsaP256.GenerateKey()), Extensions = [SubjectAlternativeNames("example.com"), AuthorityKeyIdentifier(KeyIdentifierOf(keyInfo))] }, name, key, SignatureAlgorithm.EcdsaSha256);

		CertificateValidationResult result = await Validate([root.Certificate], [leaf, .. expired]);

		await AssertInvalid(result, stopped ? [CertificateValidationError.Expired, CertificateValidationError.Unspecified] : [CertificateValidationError.Expired], CertificatePathEnd.TrustAnchor, leaf, expired[0], root.Certificate);
	}

	// The second search stops at its limit of name comparisons too, on a path that the first search does not follow, and reports the best path that it ended before.
	[Test]
	public async Task ReportsTheLimitOfNameComparisonsOfTheSecondSearch()
	{
		string[] names = [.. Enumerable.Range(0, 1024).Select(static i => $"host{i}.example.com")];
		byte[][] subtrees = [.. Enumerable.Range(0, 1025).Select(static i => DnsName($"host{i}.example.com"))];
		using Authority first = Authority.CreateRoot("CN=First");
		using Authority second = Authority.CreateRoot("CN=Second", more: [NameConstraints(subtrees)]);
		using EcdsaP256 key = EcdsaP256.GenerateKey();
		byte[] keyInfo = ExportSubjectPublicKeyInfo(key);
		byte[] name = Name("CN=Intermediate");
		Template expired = new() { Subject = name, SubjectPublicKeyInfo = keyInfo, NotBefore = Now.AddDays(-2), NotAfter = Now.AddDays(-1), Extensions = CaExtensions(keyInfo) };
		Certificate ofFirst = first.Issue(expired);
		Certificate ofSecond = second.Issue(expired);
		Certificate leaf = Sign(new Template { Subject = Name("CN=Leaf"), SubjectPublicKeyInfo = ExportSubjectPublicKeyInfo(EcdsaP256.GenerateKey()), Extensions = [SubjectAlternativeNames(names)] }, name, key, SignatureAlgorithm.EcdsaSha256);

		using (Assert.Multiple())
		{
			await AssertInvalid(await Validate([first.Certificate, second.Certificate], [leaf, ofFirst, ofSecond]), [CertificateValidationError.Expired, CertificateValidationError.Unspecified], CertificatePathEnd.TrustAnchor, leaf, ofFirst, first.Certificate);
			await AssertInvalid(await Validate([first.Certificate, second.Certificate], [leaf, ofFirst]), [CertificateValidationError.Expired], CertificatePathEnd.TrustAnchor, leaf, ofFirst, first.Certificate);
		}
	}

	// At most 2^20 comparisons of a name with a subtree.
	[Test]
	public async Task StopsBeforeTooManyNameComparisons()
	{
		string[] names = [.. Enumerable.Range(0, 1024).Select(static i => $"host{i}.example.com")];
		byte[][] subtrees = [.. Enumerable.Range(0, 1024).Select(static i => DnsName($"host{i}.example.com"))];
		using Authority root = Authority.CreateRoot(more: [NameConstraints(subtrees)]);
		using Authority over = Authority.CreateRoot("CN=Over", more: [NameConstraints([.. subtrees, DnsName("example.com")])]);
		Certificate leaf = root.IssueLeaf(extensions: [SubjectAlternativeNames(names)]);
		Certificate leafOfOver = over.IssueLeaf(extensions: [SubjectAlternativeNames(names)]);

		using (Assert.Multiple())
		{
			await AssertValid(await Validate([root.Certificate], [leaf]), leaf, root.Certificate);
			await Assert.That((await Validate([over.Certificate], [leafOfOver])).Errors).Contains(CertificateValidationError.Unspecified);
		}
	}

	[Test]
	public async Task HonorsCancellation()
	{
		using Authority root = Authority.CreateRoot();
		using Authority intermediate = root.CreateIntermediate();
		using Authority other = root.CreateIntermediate();
		Certificate leaf = intermediate.IssueLeaf(extensions: [SubjectAlternativeNames("example.com")]);
		using CancellationTokenSource canceled = new();
		await canceled.CancelAsync();
		using CancellationTokenSource during = new();
		KeyLog log = new() { OnVerify = during.Cancel };
		using TrustAnchorCertificateValidator validator = new([root.Certificate], log.Import);
		CertificateValidationContext context = new([leaf, other.Certificate, intermediate.Certificate], CertificateUsage.ServerAuthentication);

		using (Assert.Multiple())
		{
			await Assert.That(async () => await validator.ValidateAsync(context, canceled.Token)).Throws<OperationCanceledException>();
			await Assert.That(async () => await validator.ValidateAsync(context, during.Token)).Throws<OperationCanceledException>();
			await Assert.That(log.Verifications).IsEqualTo(1);
		}
	}

	// One instance serves concurrent validations, which share the keys of the trust anchors.
	[Test]
	public async Task ValidatesConcurrently()
	{
		using Authority root = Authority.CreateRoot();
		using Authority intermediate = root.CreateIntermediate();
		using Authority expired = root.CreateIntermediate("CN=Expired", notAfter: Now.AddDays(-1));
		Certificate[][] chains = [[intermediate.IssueLeaf(), intermediate.Certificate], [expired.IssueLeaf(), expired.Certificate], [root.IssueLeaf()], [Authority.CreateRoot().IssueLeaf()]];
		bool[] expected = [true, false, true, false];
		using TrustAnchorCertificateValidator validator = new([root.Certificate], SignatureKey.ImportSubjectPublicKeyInfo);

		bool[] results = await Task.WhenAll(Enumerable.Range(0, 64).Select(i => Task.Run(async () => (await validator.ValidateAsync(new CertificateValidationContext(chains[i % chains.Length], CertificateUsage.ServerAuthentication))).IsValid)));

		await Assert.That(results).IsEquivalentTo(Enumerable.Range(0, 64).Select(i => expected[i % expected.Length]), CollectionOrdering.Matching);
	}

	// The validator owns the keys that it imports: those of the trust anchors until it is disposed, and the others for one validation.
	[Test]
	public async Task DisposesTheKeysThatItImports()
	{
		using Authority root = Authority.CreateRoot();
		using Authority intermediate = root.CreateIntermediate();
		Certificate leaf = intermediate.IssueLeaf();
		KeyLog log = new();
		TrustAnchorCertificateValidator validator = new([root.Certificate, root.Certificate], log.Import);
		int anchorImports = log.Imports;
		CertificateValidationContext context = new([leaf, intermediate.Certificate], CertificateUsage.ServerAuthentication);

		CertificateValidationResult result = await validator.ValidateAsync(context);
		int afterValidation = log.Disposals;
		validator.Dispose();
		validator.Dispose();

		using (Assert.Multiple())
		{
			await Assert.That(result.IsValid).IsTrue();
			await Assert.That(anchorImports).IsEqualTo(1);
			await Assert.That(afterValidation).IsEqualTo(log.Imports - 1);
			await Assert.That(log.Disposals).IsEqualTo(log.Imports);
			await Assert.That(async () => await validator.ValidateAsync(context)).ThrowsExactly<ObjectDisposedException>();
		}
	}

	[Test]
	public async Task ChecksItsArguments()
	{
		using Authority root = Authority.CreateRoot();
		using TrustAnchorCertificateValidator validator = new([root.Certificate], SignatureKey.ImportSubjectPublicKeyInfo);

		using (Assert.Multiple())
		{
			await Assert.That(() => new TrustAnchorCertificateValidator((Certificate[])null!, SignatureKey.ImportSubjectPublicKeyInfo)).ThrowsExactly<ArgumentNullException>();
			await Assert.That(() => new TrustAnchorCertificateValidator((TrustAnchor[])null!, SignatureKey.ImportSubjectPublicKeyInfo)).ThrowsExactly<ArgumentNullException>();
			await Assert.That(() => new TrustAnchorCertificateValidator((TrustAnchor[])[], SignatureKey.ImportSubjectPublicKeyInfo)).ThrowsExactly<ArgumentException>().WithParameterName("trustAnchors");
			await Assert.That(() => new TrustAnchorCertificateValidator((TrustAnchor[])[null!], SignatureKey.ImportSubjectPublicKeyInfo)).ThrowsExactly<ArgumentException>().WithParameterName("trustAnchors");
			await Assert.That(() => new TrustAnchorCertificateValidator([root.Certificate], null!)).ThrowsExactly<ArgumentNullException>();
			await Assert.That(() => new TrustAnchorCertificateValidator(Unenumerable(), null!)).ThrowsExactly<ArgumentNullException>().WithParameterName("importPublicKey");
			await Assert.That(() => new TrustAnchorCertificateValidator((Certificate[])[], SignatureKey.ImportSubjectPublicKeyInfo)).ThrowsExactly<ArgumentException>().WithParameterName("trustAnchors");
			await Assert.That(() => new TrustAnchorCertificateValidator((Certificate[])[null!], SignatureKey.ImportSubjectPublicKeyInfo)).ThrowsExactly<ArgumentException>().WithParameterName("trustAnchors");
			await Assert.That(async () => await validator.ValidateAsync(null!)).ThrowsExactly<ArgumentNullException>();
			await Assert.That(validator.MaxPathLength).IsEqualTo(8);
			await Assert.That(validator.AlgorithmPolicy).IsSameReferenceAs(CertificateAlgorithmPolicy.Default);
			await Assert.That(() => new TrustAnchorCertificateValidator([root.Certificate], SignatureKey.ImportSubjectPublicKeyInfo) { AlgorithmPolicy = null! }).ThrowsExactly<ArgumentNullException>();
			await Assert.That(validator.PathFilter).IsNull();
		}

		// The arguments are checked before the certificates are enumerated.
		static IEnumerable<Certificate> Unenumerable()
		{
			return Enumerable.Range(0, 1).Select<int, Certificate>(static _ => throw new InvalidOperationException());
		}
	}

	// The validator uses no network, so the deadline does not matter.
	[Test]
	public async Task IgnoresTheDeadline()
	{
		using Authority root = Authority.CreateRoot();
		Certificate leaf = root.IssueLeaf();
		using TrustAnchorCertificateValidator validator = new([root.Certificate], SignatureKey.ImportSubjectPublicKeyInfo);

		CertificateValidationResult result = await validator.ValidateAsync(new CertificateValidationContext([leaf], CertificateUsage.ServerAuthentication) { Deadline = DateTimeOffset.UtcNow.AddDays(-1) });

		await AssertValid(result, leaf, root.Certificate);
	}

	internal static async Task<CertificateValidationResult> Validate(IEnumerable<Certificate> anchors, Certificate[] presented, CertificateUsage usage = CertificateUsage.ServerAuthentication, string? hostName = null, string? emailAddress = null, int maxPathLength = 8, DateTimeOffset? time = null, KeyLog? log = null, Func<ReadOnlySpan<byte>, ISignatureKey>? importPublicKey = null, CertificateAlgorithmPolicy? algorithmPolicy = null)
	{
		using TrustAnchorCertificateValidator validator = new(anchors, importPublicKey ?? (log is null ? SignatureKey.ImportSubjectPublicKeyInfo : log.Import)) { MaxPathLength = maxPathLength, AlgorithmPolicy = algorithmPolicy ?? CertificateAlgorithmPolicy.Default };
		return await validator.ValidateAsync(new CertificateValidationContext(presented, usage) { HostName = hostName, EmailAddress = emailAddress, TimeProvider = time is { } at ? new FixedTimeProvider(at) : TimeProvider.System });
	}

	internal static async Task AssertValid(CertificateValidationResult result, params Certificate?[] path)
	{
		using (Assert.Multiple())
		{
			await Assert.That(result.IsValid).IsTrue().Because($"[{string.Join(", ", result.Errors)}] {result.Message}");
			await Assert.That(result.PathEnd).IsEqualTo(CertificatePathEnd.TrustAnchor);
			await AssertPath(result, path);
		}
	}

	// A null in path stands for a certificate that the test does not hold, such as one that a helper made.
	internal static Task AssertInvalid(CertificateValidationResult result, CertificateValidationError[] errors, CertificatePathEnd end, params Certificate?[] path)
	{
		return AssertInvalid(result, errors, end, "", path);
	}

	internal static async Task AssertInvalid(CertificateValidationResult result, CertificateValidationError[] errors, CertificatePathEnd end, string because, Certificate?[] path)
	{
		using (Assert.Multiple())
		{
			await Assert.That(result.Errors).IsEquivalentTo(errors, CollectionOrdering.Matching).Because($"{because}: {result.Message}");
			await Assert.That(result.PathEnd).IsEqualTo(end).Because(because);
			await Assert.That(result.Message).IsNotNull();
			await AssertPath(result, path);
		}
	}

	private static async Task AssertPath(CertificateValidationResult result, Certificate?[] path)
	{
		await Assert.That(result.Path.Count).IsEqualTo(path.Length);

		for (int i = 0; i < Math.Min(path.Length, result.Path.Count); ++i)
		{
			if (path[i] is { } expected)
			{
				await Assert.That(result.Path[i].Encoded).IsEquivalentTo(expected.Encoded.ToArray(), CollectionOrdering.Matching).Because($"certificate {i} of the path");
			}
		}
	}

	// No control character, line or paragraph separator, or unpaired surrogate, which UTF-8 cannot encode.
	private static async Task AssertOneEncodableLine(string? message, string because)
	{
		string text = message ?? "";

		await Assert.That(text.Any(static c => char.IsControl(c) || c is '\u2028' or '\u2029')).IsFalse().Because($"{because}: {text}");
		await Assert.That(() => new System.Text.UTF8Encoding(false, true).GetByteCount(text)).ThrowsNothing().Because(because);
	}

	private static async Task AssertKey(Authority root, byte[] subjectPublicKeyInfo, CertificateValidationError? error, int minRsaKeySize = 2048)
	{
		Certificate leaf = root.Issue(new Template { Subject = Name("CN=Leaf"), SubjectPublicKeyInfo = subjectPublicKeyInfo, Extensions = [SubjectAlternativeNames("example.com")] });
		CertificateValidationResult result = await Validate([root.Certificate], [leaf], algorithmPolicy: new CertificateAlgorithmPolicy { MinRsaKeySize = minRsaKeySize });

		if (error is { } expected)
		{
			await AssertInvalid(result, [expected], CertificatePathEnd.TrustAnchor, leaf, root.Certificate);
		}
		else
		{
			await AssertValid(result, leaf, root.Certificate);
		}
	}

	// A CA with a new P-256 key that both roots certify, with the certificate of each; it holds that of the second.
	internal static Authority CrossCertified(Authority first, Authority second, out Certificate ofFirst, out Certificate ofSecond)
	{
		EcdsaP256 key = EcdsaP256.GenerateKey();
		byte[] name = Name("CN=Cross-certified");
		byte[] keyInfo = ExportSubjectPublicKeyInfo(key);
		Template ca = new() { Subject = name, SubjectPublicKeyInfo = keyInfo, Extensions = CaExtensions(keyInfo) };
		(ofFirst, ofSecond) = (first.Issue(ca), second.Issue(ca));
		return new Authority(name, key, ofSecond);
	}

	private static CertificateExtension[] CaExtensionsOf(int pathLength)
	{
		return [BasicConstraints(true, pathLength), KeyUsage(X509KeyUsageFlags.KeyCertSign)];
	}

	// A certificate with the subject and key of a CA, which another key signs as issuer.
	private static Certificate Issue(Authority subject, ISignatureKey issuerKey, byte[]? issuer = null, params CertificateExtension[] more)
	{
		Template template = new()
		{
			Subject = subject.Name,
			SubjectPublicKeyInfo = subject.Certificate.PublicKeyInfo.Encoded.ToArray(),
			Extensions = [.. CaExtensions(subject.Certificate.PublicKeyInfo.Encoded.Span), .. more]
		};

		return Sign(template, issuer ?? subject.Certificate.Issuer.ToArray(), issuerKey, SignatureAlgorithm.EcdsaSha256);
	}

	// The certificate with the issuer name of a CA and its signature unchanged, so that the CA's key does not verify it.
	private static Certificate ReissuedBy(Certificate certificate, Authority issuer)
	{
		Template template = new()
		{
			Subject = certificate.Subject.ToArray(),
			SubjectPublicKeyInfo = certificate.PublicKeyInfo.Encoded.ToArray(),
			Extensions = [.. certificate.Extensions]
		};

		return Sign(template, issuer.Name, certificate.SignatureAlgorithm.Encoded.ToArray(), _ => certificate.Signature.ToArray());
	}

	// The certificate with the last byte of its signature changed.
	private static Certificate Tamper(Certificate certificate)
	{
		byte[] encoded = certificate.Encoded.ToArray();
		encoded[^1] ^= 0x01;
		return Certificate.Decode(encoded);
	}

	private static Certificate WithBrokenSignature(Certificate certificate)
	{
		return Tamper(certificate);
	}

	// A trust anchor that ends no valid path is not named for certificate_authorities: one whose key the importer does not import, and one whose key the policy refuses.
	// Neither is one whose key is of a type that IssuerKeyAlgorithms does not have, which issues no certificate of a valid path.
	[Test]
	public async Task TrustAnchorSubjectsLeaveOutTrustAnchorsThatEndNoPath()
	{
		using Authority usable = Authority.CreateRoot("CN=Usable");
		using Authority unimported = Authority.CreateRoot("CN=Unimported");
		using RSA rsa = CreateRsa();
		Certificate rsaRoot = RsaSelfSigned(rsa);
		byte[] unimportedKey = unimported.Certificate.PublicKeyInfo.Encoded.ToArray();
		using TrustAnchorCertificateValidator strict = new([unimported.Certificate, rsaRoot, usable.Certificate], subjectPublicKeyInfo => subjectPublicKeyInfo.SequenceEqual(unimportedKey) ? throw new NotSupportedException("Not this key.") : SignatureKey.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo))
		{
			AlgorithmPolicy = new CertificateAlgorithmPolicy { MinRsaKeySize = 3072 }
		};
		using TrustAnchorCertificateValidator lenient = new([unimported.Certificate, rsaRoot, usable.Certificate], SignatureKey.ImportSubjectPublicKeyInfo);
		using TrustAnchorCertificateValidator rsaIssuers = new([unimported.Certificate, rsaRoot, usable.Certificate], SignatureKey.ImportSubjectPublicKeyInfo) { AlgorithmPolicy = new CertificateAlgorithmPolicy { IssuerKeyAlgorithms = [PublicKeyAlgorithm.Rsa] } };

		using (Assert.Multiple())
		{
			await Assert.That(string.Join(',', strict.TrustAnchorSubjects.Select(static subject => Convert.ToHexString(subject.Span)))).IsEqualTo(Convert.ToHexString(usable.Name));
			await Assert.That(string.Join(',', rsaIssuers.TrustAnchorSubjects.Select(static subject => Convert.ToHexString(subject.Span)))).IsEqualTo(Convert.ToHexString(rsaRoot.Subject.Span));
			await Assert.That(string.Join(',', lenient.TrustAnchorSubjects.Select(static subject => Convert.ToHexString(subject.Span)))).IsEqualTo(string.Join(',', Convert.ToHexString(unimported.Name), Convert.ToHexString(rsaRoot.Subject.Span), Convert.ToHexString(usable.Name)));
			await Assert.That(KeepsItsStore(lenient.TrustAnchorSubjects)).IsTrue();
		}
	}

	private static Authority RsaRoot(int bits, SignatureAlgorithm algorithm)
	{
		RSA key = CreateRsa(bits);
		return new Authority(Name("CN=RSA root"), new PlatformRsaKey(key, [algorithm]), RsaSelfSigned(key, algorithm), algorithm);
	}

	internal static Certificate RsaSelfSigned(RSA key, SignatureAlgorithm algorithm = SignatureAlgorithm.RsaPkcs1Sha256, CertificateExtension[]? more = null)
	{
		(HashAlgorithmName hash, RSASignaturePadding padding) = RsaParametersOf(algorithm);
		byte[] name = Name(key.KeySize is 1024 ? "CN=Weak" : "CN=RSA root");
		byte[] subjectPublicKeyInfo = key.ExportSubjectPublicKeyInfo();
		Template template = new() { Subject = name, SubjectPublicKeyInfo = subjectPublicKeyInfo, Extensions = [.. CaExtensions(subjectPublicKeyInfo), .. more ?? []] };
		return Sign(template, name, AlgorithmIdentifier.FromSignatureAlgorithm(algorithm).Encoded.ToArray(), tbs => key.SignData(tbs, hash, padding));
	}

	// The RSAPrivateKey of a PKCS #8 key, imported with another AlgorithmIdentifier.
	private static RsaKey ImportRsaKey(byte[] pkcs8, byte[] identifier)
	{
		using RsaKey key = RsaKey.ImportPkcs8PrivateKey(pkcs8);
		return RsaKey.ImportPkcs8PrivateKey(RsaTestUtils.PrivateKeyInfo(identifier, RsaTestUtils.ExportRsaPrivateKey(key)));
	}

	// SignatureKey without RSA, so that the validator imports RSA keys with PlatformRsaKey.
	private static ISignatureKey ImportWithoutRsa(ReadOnlySpan<byte> subjectPublicKeyInfo)
	{
		ISignatureKey key = SignatureKey.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo);

		if (key is RsaKey)
		{
			key.Dispose();
			throw new NotSupportedException("No RSA.");
		}

		return key;
	}

	private static byte[] RsaSubjectPublicKeyInfo(byte[] modulus, byte[] exponent)
	{
		AsnWriter key = new(AsnEncodingRules.DER);

		using (key.PushSequence())
		{
			key.WriteIntegerUnsigned(modulus);
			key.WriteIntegerUnsigned(exponent);
		}

		AsnWriter writer = new(AsnEncodingRules.DER);

		using (writer.PushSequence())
		{
			writer.WriteEncodedValue(Sequence(Oid("1.2.840.113549.1.1.1"), [0x05, 0x00]));
			writer.WriteBitString(key.Encode());
		}

		return writer.Encode();
	}

	// An odd number of the given bit length, as the modulus of a key that is never used.
	private static byte[] OddInteger(int bits)
	{
		BigInteger value = BigInteger.One << bits - 1 | BigInteger.One;
		return value.ToByteArray(isUnsigned: true, isBigEndian: true);
	}
}
