namespace CryptoBase.X509;

// What one CRL or OCSP response says about one certificate.
internal enum RevocationStatus
{
	// The source covers the certificate and does not list it: for a CRL, for every reason; for OCSP, a good response.
	Good,

	// The source revokes the certificate.
	Revoked,

	// An OCSP response that says that the responder does not know the certificate.
	Unknown,

	// The CRL does not cover the certificate, or not for every reason.
	// Its issuer differs, it is out of scope, it is a delta or indirect CRL, or it covers only some reasons, which CoveredReasons gives.
	NotApplicable,

	// The source cannot be used, for the reason that Detail gives: bad signature, out of date, malformed or with an extension that the checker does not process.
	Invalid,
}

// The result of RevocationChecker.
// Reason and RevocationTime are set for Revoked, Reason being Unspecified if the source gives none.
// CoveredReasons is the interim_reasons_mask of RFC 5280, Sec. 6.3.3, for a CRL; it is set only once the signature has been verified, so it is empty for a CRL that goes no further.
// NextUpdate is the nextUpdate of a response that the checker accepted.
internal readonly record struct RevocationResult(RevocationStatus Status, string? Detail = null)
{
	public X509RevocationReason? Reason { get; init; }

	public DateTimeOffset? RevocationTime { get; init; }

	public CrlReasonFlags CoveredReasons { get; init; }

	public DateTimeOffset? NextUpdate { get; init; }

	// Whether the source settles the status, so that no other source need be asked.
	public bool IsConclusive => Status is RevocationStatus.Good or RevocationStatus.Revoked;
}

// Decides what a CRL or an OCSP response says about a certificate whose issuer is known, without retrieving anything.
// Each call is about one source; combining sources is the caller's.
internal static class RevocationChecker
{
	// The clock difference that an OCSP validity interval tolerates by default (RFC 9919, Sec. 5).
	public static readonly TimeSpan OcspClockSkew = TimeSpan.FromMinutes(5);

	// The reasons of RFC 5280, Sec. 6.3.2 (a): all those of ReasonFlags but unused.
	public const CrlReasonFlags AllReasons = CrlReasonFlags.KeyCompromise | CrlReasonFlags.CACompromise | CrlReasonFlags.AffiliationChanged | CrlReasonFlags.Superseded | CrlReasonFlags.CessationOfOperation | CrlReasonFlags.CertificateHold | CrlReasonFlags.PrivilegeWithdrawn | CrlReasonFlags.AACompromise;

	// The candidates for a delegated responder that a response may make the checker verify, each costing two signature checks, so that a response with many certificates of one name cannot make it work without bound.
	private const int MaxResponderCandidates = 8;

	private const string IssuerAlternativeNameOid = "2.5.29.18";
	private const string OcspExtendedRevokeOid = "1.3.6.1.5.5.7.48.1.9";
	private const string OcspCrlReferenceOid = "1.3.6.1.5.5.7.48.1.3";
	private const string OcspArchiveCutoffOid = "1.3.6.1.5.5.7.48.1.6";

	private static readonly Asn1Tag CrlUrlTag = new(TagClass.ContextSpecific, 0, true);
	private static readonly Asn1Tag CrlNumberTag = new(TagClass.ContextSpecific, 1, true);
	private static readonly Asn1Tag CrlTimeTag = new(TagClass.ContextSpecific, 2, true);

	// Checks a certificate against one CRL at a time (RFC 5280, Sec. 6.3.3), for a complete CRL of the certificate's issuer.
	// issuer is a certificate of the CRL's issuer whose validity the caller established, and issuerKey is its key; the caller keeps ownership of the key.
	// Delta and indirect CRLs are refused as NotApplicable, never as Good: a delta CRL lists only changes (Sec. 5.2.4), and an indirect CRL attributes its entries to issuers that the checker does not track (Sec. 5.3.3).
	public static RevocationResult CheckCrl(CertificateRevocationList crl, Certificate certificate, Certificate issuer, ISignatureKey issuerKey, DateTimeOffset time, CertificateAlgorithmPolicy policy)
	{
		// Sec. 6.3.3 (b)(1).
		// The names are compared byte for byte, as Sec. 5.2.5 and the path search compare them.
		// A name in another encoding is out of scope, which never reports a certificate as good.
		if (!crl.Issuer.Span.SequenceEqual(certificate.Issuer.Span))
		{
			return NotApplicable("The CRL's issuer is not the certificate's.");
		}

		DecodedCrlExtensions extensions = crl.DecodedExtensions;

		if (extensions.AuthorityKeyIdentifier.Error is not null || extensions.CrlNumber.Error is not null || extensions.DeltaCrlIndicator.Error is not null || extensions.IssuingDistributionPoint.Error is not null)
		{
			return Invalid("An extension of the CRL does not decode.");
		}

		// Sec. 5.2 and 5.3: a critical extension that is not understood forbids using the CRL for any certificate.
		// The critical CRL extensions that the checker processes; nothing else may be critical (RFC 5280, Sec. 5.2).
		// The CRL number, the freshest CRL and the authority information access extensions must not be critical (Secs. 5.2.3, 5.2.6 and 5.2.7), so a critical one is refused.
		if (CheckCriticalExtensions(crl.Extensions, [CertificateExtension.AuthorityKeyIdentifier, IssuerAlternativeNameOid, DecodedCrlExtensions.DeltaCrlIndicatorOid, DecodedCrlExtensions.IssuingDistributionPointOid], "The CRL") is { } criticalProblem)
		{
			return Invalid(criticalProblem);
		}

		if (crl.HasUnrecognizedCriticalEntryExtension)
		{
			return Invalid("A CRL entry has a critical extension that the checker does not process.");
		}

		// Sec. 5.2.3: a conforming CRL has a CRL number, and so must every version 2 CRL.
		// A version 1 CRL has no extensions at all, and Sec. 5 requires applications to process it.
		if (crl.Version is 2 && extensions.CrlNumber.Value is null)
		{
			return Invalid("The CRL has no CRL number extension.");
		}

		if (extensions.DeltaCrlIndicator.Value is not null)
		{
			return NotApplicable("The CRL is a delta CRL, which the checker does not support.");
		}

		IssuingDistributionPoint? issuingDistributionPoint = extensions.IssuingDistributionPoint.Value;

		if (GetScopeProblem(issuingDistributionPoint, certificate) is { } scopeProblem)
		{
			return NotApplicable(scopeProblem);
		}

		DecodedExtension<IReadOnlyList<CrlDistributionPoint>> distributionPoints = certificate.DecodedExtensions.CrlDistributionPoints;

		if (distributionPoints.Error is not null)
		{
			return Invalid("The certificate's CRL distribution points extension does not decode.");
		}

		CrlReasonFlags coveredReasons = GetCoveredReasons(crl, issuingDistributionPoint, certificate, distributionPoints.Value);

		if (coveredReasons is CrlReasonFlags.None)
		{
			return NotApplicable("The CRL covers none of the reasons of the certificate's distribution points.") with { CoveredReasons = coveredReasons };
		}

		// RFC 5280, Sec. 6.3.3 (f), as RFC 10007, Sec. 4, amends it: only a version 3 certificate has extensions.
		if (issuer.Version is 3 && (issuer.KeyUsage is not { } keyUsage || (keyUsage & X509KeyUsageFlags.CrlSign) is 0))
		{
			return Invalid("The CRL's issuer does not have a key usage extension that asserts cRLSign.");
		}

		if (time < crl.ThisUpdate)
		{
			return Invalid("The CRL is not yet valid.");
		}

		// Sec. 5.1.2.5 leaves a CRL without nextUpdate to the application.
		// Without it, nothing bounds how old the CRL may be, so it is not used.
		if (crl.NextUpdate is not { } nextUpdate)
		{
			return Invalid("The CRL has no nextUpdate.");
		}

		if (time >= nextUpdate)
		{
			return Invalid("The CRL has expired.");
		}

		// Sec. 5.2.1: the key identifier must name the key of the issuer's certificate.
		if (extensions.AuthorityKeyIdentifier.Value?.KeyIdentifier is { } keyIdentifier && issuer.DecodedExtensions.SubjectKeyIdentifier.Value is { } subjectKeyIdentifier && !keyIdentifier.Span.SequenceEqual(subjectKeyIdentifier.Span))
		{
			return Invalid("The CRL's authority key identifier is not the issuer's subject key identifier.");
		}

		if (CheckSignatureAlgorithm(crl.SignatureAlgorithm, policy, "The CRL") is { } algorithmProblem)
		{
			return Invalid(algorithmProblem);
		}

		// Sec. 6.3.3 (g).
		if (!crl.VerifySignature(issuerKey, issuer.PublicKeyInfo.Encoded))
		{
			return Invalid("The CRL's signature does not verify with the issuer's key.");
		}

		// Sec. 6.3.3 (j).
		if (crl.TryGetEntry(certificate.SerialNumber.Span, out RevokedCertificate entry))
		{
			if (entry.ReasonCode is X509RevocationReason.RemoveFromCrl)
			{
				return Invalid("A complete CRL lists the certificate with the reason removeFromCRL, which only a delta CRL may use (Sec. 5.3.1).");
			}

			return new RevocationResult(RevocationStatus.Revoked)
			{
				Reason = entry.ReasonCode ?? X509RevocationReason.Unspecified,
				RevocationTime = entry.RevocationDate,
				CoveredReasons = coveredReasons
			};
		}

		// Sec. 6.3.3 (d) and (l): a CRL for some reasons alone says nothing about the others.
		if (coveredReasons is not AllReasons)
		{
			return NotApplicable("The CRL covers only some revocation reasons.") with { CoveredReasons = coveredReasons };
		}

		return new RevocationResult(RevocationStatus.Good) { CoveredReasons = coveredReasons };
	}

	// Checks a certificate against an OCSP response (RFC 6960, Sec. 3.2 and 4.2.2.2).
	// issuer is the certificate's issuer, and issuerKey its key, which the caller keeps; importPublicKey is the importer of TrustAnchorCertificateValidator, for a delegated responder's key.
	// revocationLists are the CRLs of the issuer that the caller gave, which may revoke a delegated responder's certificate.
	// The response's certificates are not trusted by themselves: a delegated responder must be issued directly by issuer, as Sec. 4.2.2.2 requires.
	public static RevocationResult CheckOcsp(OcspResponse response, Certificate certificate, Certificate issuer, ISignatureKey issuerKey, Func<ReadOnlySpan<byte>, ISignatureKey> importPublicKey, DateTimeOffset time, CertificateAlgorithmPolicy policy, CertificateRevocationList[] revocationLists)
	{
		return response switch
		{
			OcspResponse.Error => Invalid($"The responder answered {response.Status}."),
			OcspResponse.Other other => Invalid($"The response has the type {other.ResponseType}, not id-pkix-ocsp-basic."),
			OcspResponse.Basic basic => CheckBasicOcsp(basic, certificate, issuer, issuerKey, importPublicKey, time, policy, revocationLists)
		};
	}

	private static RevocationResult CheckBasicOcsp(OcspResponse.Basic response, Certificate certificate, Certificate issuer, ISignatureKey issuerKey, Func<ReadOnlySpan<byte>, ISignatureKey> importPublicKey, DateTimeOffset time, CertificateAlgorithmPolicy policy, CertificateRevocationList[] revocationLists)
	{
		// RFC 6960, Sec. 4.1.2: an extension may be critical if it is one that the checker understands, whose meaning is to inform.
		// The others are refused.
		if (CheckCriticalExtensions(response.Extensions, [OcspRequest.NonceOid, OcspExtendedRevokeOid], "The response") is { } criticalProblem)
		{
			return Invalid(criticalProblem);
		}

		// Sec. 3.2, requirement 1.
		// Of several responses for the certificate, the most severe that is current stands.
		if (FindSingleResponse(response, certificate, issuer, time, out string? singleProblem) is not { NextUpdate: { } nextUpdate } selected)
		{
			return Invalid(singleProblem ?? "The response has no status for the certificate.");
		}

		// A delegated responder's certificate must also be valid at the time.
		if ((CheckSignatureAlgorithm(response.SignatureAlgorithm, policy, "The response") ?? CheckSigner(response, issuer, issuerKey, importPublicKey, policy, time, revocationLists, out _)) is { } signerProblem)
		{
			return Invalid(signerProblem);
		}

		return selected.Status switch
		{
			OcspCertificateStatus.Good => new RevocationResult(RevocationStatus.Good) { NextUpdate = nextUpdate },
			OcspCertificateStatus.Unknown => new RevocationResult(RevocationStatus.Unknown) { NextUpdate = nextUpdate },
			OcspCertificateStatus.Revoked revoked => new RevocationResult(RevocationStatus.Revoked)
			{
				Reason = revoked.RevocationReason ?? X509RevocationReason.Unspecified,
				RevocationTime = revoked.RevocationTime,
				NextUpdate = nextUpdate
			}
		};
	}

	private static RevocationResult NotApplicable(string detail)
	{
		return new RevocationResult(RevocationStatus.NotApplicable, detail);
	}

	private static RevocationResult Invalid(string detail)
	{
		return new RevocationResult(RevocationStatus.Invalid, detail);
	}

	// The problem with the algorithm that signs the source that subject names, a CRL or a response, if its signature cannot be verified.
	// Either the policy refuses the algorithm, or the package does not support it.
	private static string? CheckSignatureAlgorithm(AlgorithmIdentifier algorithm, CertificateAlgorithmPolicy policy, string subject)
	{
		return policy.CheckSignatureAlgorithm(algorithm) switch
		{
			null => null,
			CertificateValidationError.WeakAlgorithm => $"{subject} is signed with {algorithm.Oid}, which the policy refuses.",
			_ => $"{subject} is signed with {algorithm.Oid}, which is not supported."
		};
	}

	// The problem with the first critical extension that the checker cannot process, for the source that subject names.
	// That is one that it does not understand, or one whose value it cannot take as meant.
	// A noncritical one is ignored, as it could be if it were not understood.
	private static string? CheckCriticalExtensions(IReadOnlyList<CertificateExtension> extensions, ReadOnlySpan<string> understood, string subject)
	{
		for (int i = 0; i < extensions.Count; ++i)
		{
			CertificateExtension extension = extensions[i];

			if (!extension.Critical)
			{
				continue;
			}

			if (!understood.Contains(extension.Oid))
			{
				return $"{subject} has the critical extension {extension.Oid}, which the checker does not process.";
			}

			if (CheckValue(extension) is { } problem)
			{
				return $"{subject} has the critical extension {extension.Oid}, {problem}.";
			}
		}

		return null;
	}

	// What keeps the checker from taking the value of an extension as meant, for those that it understands without reading them elsewhere.
	// That is a value that, read whole, does not decode as its type, or that has a part that the checker does not process.
	// The checker reads the others where it processes them, and checks that they decode there.
	private static string? CheckValue(CertificateExtension extension)
	{
		DerReader reader = new(extension.Value);

		try
		{
			switch (extension.Oid)
			{
				// RFC 5280, Sec. 5.2.2: GeneralNames, which should not be critical.
				// GeneralName reads the ORAddress of an x400Address and the DirectoryStrings of an ediPartyName only as DER elements, and nothing interprets these forms, so a name of either is refused whatever its value, as name constraints on them are.
				// The value of an otherName is ANY, which a DER element is.
				case IssuerAlternativeNameOid:
				{
					GeneralName[] names = GeneralName.ReadGeneralNames(ref reader);
					reader.ThrowIfNotEmpty();

					foreach (GeneralName name in names)
					{
						if (name.Type is GeneralNameType.X400Address or GeneralNameType.EdiPartyName)
						{
							return $"with a name of the form {name.Type}, which the checker does not process";
						}
					}

					return null;
				}
				// RFC 6960, Sec. 4.4.4, and RFC 5280, Sec. 5.3.2, which RFC 6960, Sec. 4.4.5, allows in a single response: a GeneralizedTime.
				case OcspArchiveCutoffOid or CertificateRevocationList.InvalidityDateOid:
				{
					X509Time.ReadGeneralizedTime(ref reader);
					break;
				}
				// RFC 5280, Sec. 5.3.1: one CRLReason.
				case CertificateRevocationList.ReasonCodeOid:
				{
					CertificateRevocationList.ReadReason(reader.ReadEnumeratedBytes().Span);
					break;
				}
				case OcspCrlReferenceOid:
				{
					ReadCrlId(ref reader);
					break;
				}
				// RFC 6960, Sec. 4.4.8: NULL.
				case OcspExtendedRevokeOid:
				{
					reader.ReadNull();
					break;
				}
				default:
				{
					return null;
				}
			}

			reader.ThrowIfNotEmpty();
			return null;
		}
		catch (AsnContentException)
		{
			return "whose value does not decode";
		}
	}

	// CrlID ::= SEQUENCE { crlUrl [0] EXPLICIT IA5String OPTIONAL, crlNum [1] EXPLICIT INTEGER OPTIONAL, crlTime [2] EXPLICIT GeneralizedTime OPTIONAL } (RFC 6960, Sec. 4.4.2).
	private static void ReadCrlId(ref DerReader reader)
	{
		DerReader crlId = reader.ReadSequence();

		if (crlId.TryReadExplicit(CrlUrlTag, out DerReader url))
		{
			new ValueAsnReader(url.GetRemaining().Span, AsnEncodingRules.DER).ReadCharacterString(UniversalTagNumber.IA5String);
		}

		if (crlId.TryReadExplicit(CrlNumberTag, out DerReader number))
		{
			number.ReadIntegerBytes();
		}

		if (crlId.TryReadExplicit(CrlTimeTag, out DerReader time))
		{
			X509Time.ReadGeneralizedTime(ref time);
		}

		crlId.ThrowIfNotEmpty();
	}

	// RFC 5280, Sec. 6.3.3 (b)(2) (ii) to (iv), and the indirect CRLs that the checker does not support.
	// A certificate without basic constraints, as one of version 1 or 2, counts as an end entity certificate, which it is.
	// The path search rejects an intermediate certificate that does not assert cA.
	private static string? GetScopeProblem(IssuingDistributionPoint? point, Certificate certificate)
	{
		if (point is null)
		{
			return null;
		}

		if (point.IndirectCrl)
		{
			return "The CRL is an indirect CRL, which the checker does not support.";
		}

		if (point.OnlyContainsAttributeCertificates)
		{
			return "The CRL covers only attribute certificates.";
		}

		bool certificateAuthority = certificate.DecodedExtensions.BasicConstraints.Value is { CertificateAuthority: true };

		if (point.OnlyContainsUserCertificates && certificateAuthority)
		{
			return "The CRL covers only end entity certificates.";
		}

		return point.OnlyContainsCACertificates && !certificateAuthority ? "The CRL covers only CA certificates." : null;
	}

	// The interim_reasons_mask of Sec. 6.3.3 (d): the reasons of the distribution points of the certificate whose names match the CRL's, and of the distribution point that the last paragraph of Sec. 6.3.3 assumes for a CRL not specified in one, named by the certificate's issuer.
	// A distribution point with a cRLIssuer is for an indirect CRL, which is not supported.
	private static CrlReasonFlags GetCoveredReasons(CertificateRevocationList crl, IssuingDistributionPoint? point, Certificate certificate, IReadOnlyList<CrlDistributionPoint>? distributionPoints)
	{
		CrlReasonFlags onlySomeReasons = point?.OnlySomeReasons ?? AllReasons;

		if (point?.DistributionPoint is not { } name)
		{
			return onlySomeReasons & AllReasons;
		}

		IReadOnlyList<GeneralName> names = name.GetNames(crl.Issuer);
		CrlReasonFlags covered = CrlReasonFlags.None;

		if (distributionPoints is not null)
		{
			for (int i = 0; i < distributionPoints.Count; ++i)
			{
				CrlDistributionPoint distributionPoint = distributionPoints[i];

				if (distributionPoint.CrlIssuer is null && distributionPoint.DistributionPoint is { } pointName && NamesMatch(names, pointName.GetNames(certificate.Issuer)))
				{
					covered |= (distributionPoint.Reasons ?? AllReasons) & onlySomeReasons;
				}
			}
		}

		if (NamesMatch(names, GetIssuerNames(certificate)))
		{
			covered |= onlySomeReasons;
		}

		return covered & AllReasons;
	}

	// The certificate's issuer, as a directoryName, and the names of its issuer alternative name extension, if that decodes.
	private static IReadOnlyList<GeneralName> GetIssuerNames(Certificate certificate)
	{
		List<GeneralName> names = [new(GeneralNameType.DirectoryName, certificate.Issuer)];
		IReadOnlyList<CertificateExtension> extensions = certificate.Extensions;

		for (int i = 0; i < extensions.Count; ++i)
		{
			if (extensions[i].Oid is IssuerAlternativeNameOid)
			{
				try
				{
					DerReader reader = new(extensions[i].Value);
					GeneralName[] alternatives = GeneralName.ReadGeneralNames(ref reader);
					reader.ThrowIfNotEmpty();
					names.AddRange(alternatives);
				}
				catch (AsnContentException)
				{
				}

				break;
			}
		}

		return names;
	}

	private static bool NamesMatch(IReadOnlyList<GeneralName> first, IReadOnlyList<GeneralName> second)
	{
		for (int i = 0; i < first.Count; ++i)
		{
			for (int j = 0; j < second.Count; ++j)
			{
				if (first[i].Type == second[j].Type && first[i].Value.Span.SequenceEqual(second[j].Value.Span))
				{
					return true;
				}
			}
		}

		return false;
	}

	// The response for the certificate that stands, or null with the problem that makes the response invalid.
	// A response that is not current tells nothing, so the most severe of those that are current stands, and of those as severe, the one with the earliest nextUpdate.
	// One of them with a critical extension that the checker cannot process makes the response invalid, so that the result does not depend on their order.
	// Without a current one, the problem of the most severe stands, that of its extensions before that of its times.
	private static OcspSingleResponse? FindSingleResponse(OcspResponse.Basic response, Certificate certificate, Certificate issuer, DateTimeOffset time, out string? problem)
	{
		IReadOnlyList<OcspSingleResponse> responses = response.Responses;
		OcspSingleResponse? selected = null;
		OcspSingleResponse? stale = null;
		problem = null;

		for (int i = 0; i < responses.Count; ++i)
		{
			OcspSingleResponse candidate = responses[i];

			if (!candidate.CertificateId.Matches(certificate, issuer))
			{
				continue;
			}

			if (CheckTimes(candidate, time) is not null)
			{
				if (stale is null || Severity(candidate.Status) > Severity(stale.Status))
				{
					stale = candidate;
				}

				continue;
			}

			string? extensionProblem = CheckSingleExtensions(candidate);

			if (selected is null || Severity(candidate.Status) > Severity(selected.Status))
			{
				selected = candidate;
				problem = extensionProblem;
			}
			else if (Severity(candidate.Status) == Severity(selected.Status))
			{
				problem ??= extensionProblem;

				if (candidate.NextUpdate < selected.NextUpdate)
				{
					selected = candidate;
				}
			}
		}

		if (selected is null)
		{
			problem = stale is null ? null : CheckSingleExtensions(stale) ?? CheckTimes(stale, time);
			return null;
		}

		return problem is null ? selected : null;

		static int Severity(OcspCertificateStatus status)
		{
			return status switch
			{
				OcspCertificateStatus.Revoked => 2,
				OcspCertificateStatus.Unknown => 1,
				OcspCertificateStatus.Good => 0
			};
		}
	}

	private static string? CheckSingleExtensions(OcspSingleResponse single)
	{
		return CheckCriticalExtensions(single.Extensions, [OcspCrlReferenceOid, OcspArchiveCutoffOid, CertificateRevocationList.ReasonCodeOid, CertificateRevocationList.InvalidityDateOid], "The response for the certificate");
	}

	// Sec. 4.2.2.1, and RFC 9919, Sec. 5: thisUpdate at or before now and nextUpdate at or after now, within the skew.
	// RFC 9919, Sec. 5, requires a client to reject a response without nextUpdate, as nothing else bounds its age.
	// The skew is compared with the differences, which a TimeSpan always holds, as moving a time by it could go beyond the range of DateTimeOffset.
	private static string? CheckTimes(OcspSingleResponse single, DateTimeOffset time)
	{
		if (single.ThisUpdate - time > OcspClockSkew)
		{
			return "The response is not yet valid.";
		}

		if (single.NextUpdate is not { } nextUpdate)
		{
			return "The response has no nextUpdate.";
		}

		// The skew widens each end on its own, so an interval that ends before it begins would pass within it.
		if (nextUpdate < single.ThisUpdate)
		{
			return "The response's nextUpdate is before its thisUpdate.";
		}

		return time - nextUpdate > OcspClockSkew ? "The response has expired." : null;
	}

	// A byName ResponderID matches the subject by RFC 5280, Sec. 7.1, as RFC 6960 asks no encoding of it.
	// The match only picks the candidates whose key must verify the signature, of which MaxResponderCandidates bounds the certificates.
	private static bool IsResponder(OcspResponderId responder, Certificate certificate)
	{
		return responder switch
		{
			OcspResponderId.ByName byName => DistinguishedName.AreEqual(byName.Name, certificate.Subject),
			OcspResponderId.ByKey byKey => HasKeyHash(certificate, byKey.KeyHash.Span)
		};
	}

	private static bool HasKeyHash(Certificate certificate, ReadOnlySpan<byte> keyHash)
	{
		Span<byte> digest = stackalloc byte[SHA1.HashSizeInBytes];
		SHA1.HashData(certificate.PublicKeyInfo.PublicKey.Span, digest);
		return keyHash.SequenceEqual(digest);
	}

	// The authorized responder that signed the response (RFC 6960, Sec. 4.2.2.2), which OcspResponse.Basic.FindResponder describes: issuer itself, or a delegated responder's certificate of the response; null, with the problem, if there is none.
	// Neither the response's times nor whether it covers a certificate are checked.
	// With a time, a delegated responder's certificate must be valid then, which no clock skew widens: CheckOcsp gives the time of the validation, and FindResponder none, leaving the time to its caller.
	// A candidate that is not valid then fails as one that fails any other check, so the next candidate is tried and the first problem stands.
	internal static string? CheckResponder(OcspResponse.Basic response, Certificate issuer, Func<ReadOnlySpan<byte>, ISignatureKey> importPublicKey, CertificateAlgorithmPolicy policy, DateTimeOffset? time, out Certificate? responder)
	{
		responder = null;

		if (CheckSignatureAlgorithm(response.SignatureAlgorithm, policy, "The response") is { } algorithmProblem)
		{
			return algorithmProblem;
		}

		using ISignatureKey? issuerKey = TrustAnchorCertificateValidator.ImportKey(importPublicKey, issuer.PublicKeyInfo, out _, out string? importMessage);
		return issuerKey is null ? $"The issuer's key cannot be imported: {importMessage}" : CheckSigner(response, issuer, issuerKey, importPublicKey, policy, time, [], out responder);
	}

	// RFC 6960, Sec. 4.2.2.2: the signer must be the CA that issued the certificate, or a certificate in the response that it issued directly, which holds id-kp-OCSPSigning.
	private static string? CheckSigner(OcspResponse.Basic response, Certificate issuer, ISignatureKey issuerKey, Func<ReadOnlySpan<byte>, ISignatureKey> importPublicKey, CertificateAlgorithmPolicy policy, DateTimeOffset? time, CertificateRevocationList[] revocationLists, out Certificate? responder)
	{
		string? problem = null;
		responder = null;

		if (IsResponder(response.Responder, issuer))
		{
			if (response.VerifySignature(issuerKey))
			{
				responder = issuer;
				return null;
			}

			// A byName ResponderID does not tell the CA from a delegated responder that has its name.
			problem = "The response's signature does not verify with the issuer's key.";
		}

		// draft-ietf-plants-merkle-tree-certs-09, Sec. 5.4: the key of a Merkle Tree CA may sign the response, but no certificate, such as that of a delegated responder.
		if (issuer.DecodedExtensions.HasMerkleTreeAuthority)
		{
			return problem ?? "The response's responder is not the certificate's issuer, a Merkle Tree CA, whose key signs no certificate of a delegated responder.";
		}

		int candidates = 0;
		IReadOnlyList<Certificate> certificates = response.Certificates;

		for (int i = 0; i < certificates.Count; ++i)
		{
			Certificate candidate = certificates[i];

			if (!IsResponder(response.Responder, candidate))
			{
				continue;
			}

			if (++candidates > MaxResponderCandidates)
			{
				return $"The response names more than {MaxResponderCandidates} certificates as its responder.";
			}

			if (CheckDelegatedResponder(response, candidate, issuer, issuerKey, importPublicKey, policy, time, revocationLists) is not { } candidateProblem)
			{
				responder = candidate;
				return null;
			}

			problem ??= candidateProblem;
		}

		return problem ?? "The response's responder is neither the certificate's issuer nor a certificate in the response.";
	}

	// The responder's certificate is checked against its issuer alone, as Sec. 4.2.2.2 asks, not on a path of its own, so no name constraints or policies, the issuer's or those above it, apply to it.
	// Its names give it no authority, as it answers only for the certificates of that issuer, which could sign the response itself.
	// Of the sources of its status, only the CRLs that the caller gave are looked at, as RFC 6960, Sec. 4.2.2.2.1, leaves its check to local policy, unless it has the id-pkix-ocsp-nocheck or noRevAvail extension.
	private static string? CheckDelegatedResponder(OcspResponse.Basic response, Certificate candidate, Certificate issuer, ISignatureKey issuerKey, Func<ReadOnlySpan<byte>, ISignatureKey> importPublicKey, CertificateAlgorithmPolicy policy, DateTimeOffset? time, CertificateRevocationList[] revocationLists)
	{
		if (!candidate.Issuer.Span.SequenceEqual(issuer.Subject.Span))
		{
			return "The responder's certificate is not issued by the CA that issued the certificate.";
		}

		if (time is { } at && !candidate.IsValidAt(at))
		{
			return "The responder's certificate is not valid at the time.";
		}

		DecodedExtensions decoded = candidate.DecodedExtensions;

		if (decoded.BasicConstraints.Error is not null || decoded.ExtendedKeyUsage.Error is not null || decoded.SubjectAlternativeName.Error is not null || decoded.NameConstraints.Error is not null || decoded.AuthorityKeyIdentifier.Error is not null || decoded.SubjectKeyIdentifier.Error is not null || decoded.OcspNoCheck.Error is not null || decoded.NoRevocationAvailable.Error is not null || decoded.CrlDistributionPoints.Error is not null)
		{
			return "The responder's certificate has an extension that does not decode.";
		}

		if (decoded.FindNoRevocationAvailableProblem() is { } problem)
		{
			return $"The responder's certificate {problem}.";
		}

		// A critical CRL distribution points extension is processed through the points of the issuer's own CRLs alone, as an indirect CRL is not supported (RFC 5280, Sec. 4.2).
		if (candidate.Extensions.Any(static extension => extension is { Oid: CertificateExtension.CrlDistributionPoints, Critical: true }) && decoded.CrlDistributionPoints.Value!.All(static point => point.CrlIssuer is not null))
		{
			return "The responder's certificate has a critical CRL distribution points extension of indirect CRLs alone, which the checker does not process.";
		}

		// As in a path, no certificate that is issued may have the extension, critical or not.
		if (decoded.HasMerkleTreeAuthority)
		{
			return "The responder's certificate is that of a Merkle Tree CA.";
		}

		if (decoded.ExtendedKeyUsage.Value?.Contains(ExtendedKeyUsage.OcspSigning) is not true)
		{
			return "The responder's certificate does not assert id-kp-OCSPSigning.";
		}

		if (candidate.KeyUsage is { } keyUsage && (keyUsage & X509KeyUsageFlags.DigitalSignature) is 0)
		{
			return "The key usage extension of the responder's certificate does not assert digitalSignature.";
		}

		// As on a path, a critical subject alternative name that decodes is processed whatever the forms of its names.
		// RFC 5280, Sec. 4.2.1.6, requires it critical when the subject is empty, and the names give the responder no authority.
		// The CRL distribution points are processed for the CRLs that the caller gives, and Sec. 4.2.1.13 leaves their criticality to the CA.
		if (CheckCriticalExtensions(candidate.Extensions, [CertificateExtension.BasicConstraints, CertificateExtension.KeyUsage, CertificateExtension.ExtendedKeyUsage, CertificateExtension.SubjectAlternativeName, CertificateExtension.CrlDistributionPoints, DecodedExtensions.OcspNoCheckOid], "The responder's certificate") is { } criticalProblem)
		{
			return criticalProblem;
		}

		if (policy.CheckSignatureAlgorithm(candidate.SignatureAlgorithm) is not null)
		{
			return $"The responder's certificate is signed with {candidate.SignatureAlgorithm.Oid}, which the policy refuses or does not support.";
		}

		if (policy.CheckPublicKey(candidate.PublicKeyInfo, out string? reason) is not null)
		{
			return $"The responder's certificate {reason}.";
		}

		using ISignatureKey? candidateKey = TrustAnchorCertificateValidator.ImportKey(importPublicKey, candidate.PublicKeyInfo, out _, out string? importMessage);

		if (candidateKey is null)
		{
			return $"The responder's key cannot be imported: {importMessage}";
		}

		if (!response.VerifySignature(candidateKey))
		{
			return "The response's signature does not verify with the responder's key.";
		}

		if (!candidate.VerifySignature(issuerKey))
		{
			return "The responder's certificate's signature does not verify with the issuer's key.";
		}

		if (time is { } now && !decoded.IsExemptFromRevocationCheck)
		{
			foreach (CertificateRevocationList crl in revocationLists)
			{
				if (CheckCrl(crl, candidate, issuer, issuerKey, now, policy).Status is RevocationStatus.Revoked)
				{
					return "A CRL that the caller gave revokes the responder's certificate.";
				}
			}
		}

		return null;
	}
}
