using CryptoBase.Abstractions.Signatures;
using CryptoBase.Signatures;
using CryptoBase.X509;
using static CryptoBase.Tests.X509.MerkleTreePathTest;
using static CryptoBase.Tests.X509.MerkleTreeTrustAnchorTest;
using static CryptoBase.Tests.X509.TestPki;
using static CryptoBase.Tests.X509.TrustAnchorCertificateValidatorTest;
using static CryptoBase.Tests.X509.X509TestUtils;

namespace CryptoBase.Tests.X509;

// What TrustAnchorCertificateValidator makes of the landmarks that TryUpdateLandmarks gives it (draft-ietf-plants-merkle-tree-certs-09, Secs. 6.4, 7.2, 7.4 and 8.2.1): the certificates that it accepts, and the trust anchor IDs that it names.
// MerkleTreeLandmarksTest has the rules of an update.
internal sealed class MerkleTreeLandmarkPathTest
{
	// Landmark n has 4n entries and expires on day 10n, landmark 3 with the certificates of the tests.
	// The subtrees of landmark 2 are [4, 6) and [6, 8), and those of landmark 3 are [8, 10) and [10, 12).
	private static readonly MerkleTreeLandmark[] Landmarks = [new(0, 0, DateTimeOffset.UnixEpoch), new(1, 4, Now.AddDays(10)), new(2, 8, Now.AddDays(20)), new(3, 12, Now.AddDays(30))];

	// A landmark-relative certificate has no signature, or one of a cosigner that does not exist (GREASE, Sec. 6.2 of the draft).
	[Test]
	[MatrixDataSource]
	public async Task AcceptsALandmarkRelativeCertificateOnceItKnowsTheLandmark([Matrix(0, 1)] int requiredOperators, [Matrix(false, true)] bool hasCertificate, [Matrix(false, true)] bool hasGrease)
	{
		using TestMerkleTreeAuthority ca = new();
		using TestMerkleTreeCosigner mirror = new("32473.2", "Mirror");
		using TestMerkleTreeCosigner nobody = new("32473.3", "Nobody");
		TestMerkleTreeLog log = new(ca, size: 8);
		Certificate certificate = ca.CreateCertificate();
		Certificate leaf = hasGrease ? log.Issue(5, 4, 6, nobody) : log.Issue(5, 4, 6);
		Certificate[] path = hasCertificate ? [leaf, certificate] : [leaf];
		TrustAnchor authority = new(hasCertificate ? ca.Trust(certificate, requiredOperators, mirror) : ca.Trust(requiredOperators, mirror));
		using TrustAnchorCertificateValidator validator = new([authority], SignatureKey.ImportSubjectPublicKeyInfo);

		CertificateValidationResult before = await Validate(validator, [leaf]);
		bool isUpdated = validator.TryUpdateLandmarks(log.CreateUpdate(Landmarks[..3], 8, ca, mirror), Now, out string? problem);
		CertificateValidationResult after = await Validate(validator, [leaf]);

		using (Assert.Multiple())
		{
			await AssertInvalid(before, [CertificateValidationError.InvalidSignature], CertificatePathEnd.TrustAnchor, path);
			await Assert.That(before.Message).IsEqualTo("The subtree [4, 6) of log 1 of the trust anchor (32473.1), in which the peer's certificate (CN=Entry 5) is proven, is not one of an active landmark that the validator knows, and has no valid signature of the CA.");
			await Assert.That(isUpdated).IsTrue();
			await Assert.That(problem).IsNull();
			await AssertValid(after, path);
			await Assert.That(after.TrustAnchor).IsSameReferenceAs(authority);
		}
	}

	// Sec. 7.2 of the draft: the hash of a trusted subtree decides alone, so that not even the CA and all of its cosigners together make the validator accept another view of the log.
	[Test]
	public async Task RefusesACertificateOfAnotherViewOfTheLogWhoeverSignedIt()
	{
		using TestMerkleTreeAuthority ca = new();
		using TestMerkleTreeCosigner mirror = new("32473.2", "Mirror");
		TestMerkleTreeLog log = new(ca, size: 8);
		TestMerkleTreeLog fork = new(ca, size: 5);
		fork.Add(LeafTemplate());
		fork.Grow(8);
		Certificate leaf = fork.Issue(5, 4, 6, ca, mirror);
		using TrustAnchorCertificateValidator validator = new([new TrustAnchor(ca.Trust(1, mirror))], SignatureKey.ImportSubjectPublicKeyInfo);

		CertificateValidationResult before = await Validate(validator, [leaf]);
		bool isUpdated = validator.TryUpdateLandmarks(log.CreateUpdate(Landmarks[..3], 8, ca, mirror), Now, out _);
		CertificateValidationResult after = await Validate(validator, [leaf]);

		using (Assert.Multiple())
		{
			await AssertValid(before, leaf);
			await Assert.That(isUpdated).IsTrue();
			await AssertInvalid(after, [CertificateValidationError.InvalidSignature], CertificatePathEnd.TrustAnchor, leaf);
			await Assert.That(after.Message).IsEqualTo("The inclusion proof of the peer's certificate (CN=Leaf) does not lead to the hash with which the subtree [4, 6) of log 1 of the trust anchor (32473.1) is trusted.");
		}
	}

	// A landmark is active up to and including its expiration (Sec. 6.4.1 of the draft), to the second; its subtrees are then like any other, which the signatures decide.
	[Test]
	public async Task RequiresTheSignaturesAgainOnceTheLandmarkHasExpired()
	{
		using TestMerkleTreeAuthority ca = new();
		using TestMerkleTreeCosigner mirror = new("32473.2", "Mirror");
		TestMerkleTreeLog log = new(ca, size: 8);
		Certificate relative = log.Issue(5, 4, 6);
		Certificate standalone = log.Issue(5, 4, 6, ca, mirror);
		using TrustAnchorCertificateValidator validator = new([new TrustAnchor(ca.Trust(1, mirror))], SignatureKey.ImportSubjectPublicKeyInfo);
		DateTimeOffset last = Now.AddDays(20).AddMilliseconds(999);
		DateTimeOffset later = Now.AddDays(20).AddSeconds(1);

		using (Assert.Multiple())
		{
			await Assert.That(validator.TryUpdateLandmarks(log.CreateUpdate(Landmarks[..3], 8, ca, mirror), last, out _)).IsTrue();
			await AssertValid(await Validate(validator, [relative], last), relative);
			await AssertInvalid(await Validate(validator, [relative], later), [CertificateValidationError.InvalidSignature], CertificatePathEnd.TrustAnchor, relative);
			await AssertValid(await Validate(validator, [standalone], later), standalone);
		}
	}

	// A subtree is trusted in its log alone, even if another one has the same tree: one of another number, or one of another CA, which puts the name of this CA in its entries.
	// The signature of the other CA says nothing about a certificate with the name of this one either.
	[Test]
	[Arguments("32473.1", 2)]
	[Arguments("32473.5", 1)]
	public async Task ALogOfTheSameTreeVouchesForNoCertificateOfAnother(string id, int logNumber)
	{
		using TestMerkleTreeAuthority ca = new();
		using TestMerkleTreeAuthority other = new("32473.5");
		TestMerkleTreeAuthority owner = id == other.Id.ToString() ? other : ca;
		TestMerkleTreeLog log = new(ca, size: 8);
		TestMerkleTreeLog copy = log.Copy(owner, logNumber);
		Certificate leaf = log.Issue(5, 4, 6);
		Certificate signed = copy.Issue(5, 4, 8, other);
		using TrustAnchorCertificateValidator validator = new([new TrustAnchor(ca.Trust()), new TrustAnchor(other.Trust())], SignatureKey.ImportSubjectPublicKeyInfo);

		using (Assert.Multiple())
		{
			await Assert.That(copy.Tree.Hash(0, 8)).IsEquivalentTo(log.Tree.Hash(0, 8), CollectionOrdering.Matching);
			await Assert.That(validator.TryUpdateLandmarks(copy.CreateUpdate(Landmarks[..3], 8, owner), Now, out _)).IsTrue();
			await AssertInvalid(await Validate(validator, [leaf]), [CertificateValidationError.InvalidSignature], CertificatePathEnd.TrustAnchor, leaf);
			await AssertInvalid(await Validate(validator, [signed]), [CertificateValidationError.InvalidSignature], CertificatePathEnd.TrustAnchor, signed);
			await Assert.That(validator.TryUpdateLandmarks(log.CreateUpdate(Landmarks[..3], 8, ca), Now, out _)).IsTrue();
			await AssertValid(await Validate(validator, [leaf]), leaf);
		}
	}

	// A validation sees the landmarks that the validator had when it started, although the validator learns some in the middle of it, from its own PathFilter.
	// The CA that issued the certificate of the peer has a certificate of an ordinary CA, whose path the filter refuses, and a landmark-relative one, which the search tries next.
	[Test]
	public async Task AValidationKeepsTheLandmarksWithWhichItStarted()
	{
		using Authority root = Authority.CreateRoot();
		using Authority intermediate = root.CreateIntermediate();
		using TestMerkleTreeAuthority ca = new();
		TestMerkleTreeLog log = new(ca, size: 5);
		byte[] keyInfo = intermediate.Certificate.PublicKeyInfo.Encoded.ToArray();
		log.Add(new Template { Subject = intermediate.Name, SubjectPublicKeyInfo = keyInfo, Extensions = CaExtensions(keyInfo) });
		log.Grow(8);
		Certificate relative = log.Issue(5, 4, 6);
		Certificate leaf = intermediate.IssueLeaf();
		MerkleTreeLandmarkUpdate update = log.CreateUpdate(Landmarks[..3], 8, ca);
		TrustAnchor ordinary = new(root.Certificate);
		TrustAnchorCertificateValidator? running = null;
		List<bool?> updates = [];
		using TrustAnchorCertificateValidator validator = new([ordinary, new TrustAnchor(ca.Trust())], SignatureKey.ImportSubjectPublicKeyInfo)
		{
			PathFilter = (_, _, trustAnchor) =>
			{
				if (trustAnchor != ordinary)
				{
					return null;
				}

				updates.Add(running?.TryUpdateLandmarks(update, Now, out _));
				return CertificateValidationError.UntrustedRoot;
			}
		};
		running = validator;

		CertificateValidationResult during = await Validate(validator, [leaf, intermediate.Certificate, relative]);
		CertificateValidationResult after = await Validate(validator, [leaf, intermediate.Certificate, relative]);

		using (Assert.Multiple())
		{
			await Assert.That(updates).IsEquivalentTo([(bool?)true, true]);
			await AssertInvalid(during, [CertificateValidationError.UntrustedRoot], CertificatePathEnd.TrustAnchor, leaf, intermediate.Certificate, root.Certificate);
			await AssertValid(after, leaf, relative);
		}
	}

	// What the validator keeps of a retrieval is no more trusted than what a peer sends: a certificate that needs a landmark is held to the landmarks of each validation.
	// Without the landmark it is not kept, and once the landmark has expired, the validator asks for another, here for one that has the signatures.
	[Test]
	public async Task HoldsARetrievedCertificateToTheLandmarksOfEachValidation()
	{
		const string uri = "http://ca.test/intermediate.cer";
		using TestMerkleTreeAuthority ca = new();
		using Authority intermediate = ca.CreateIntermediate();
		TestMerkleTreeLog log = new(ca, size: 5);
		byte[] keyInfo = intermediate.Certificate.PublicKeyInfo.Encoded.ToArray();
		log.Add(new Template { Subject = intermediate.Name, SubjectPublicKeyInfo = keyInfo, Extensions = CaExtensions(keyInfo) });
		log.Grow(8);
		Certificate relative = log.Issue(5, 4, 6);
		Certificate leaf = intermediate.IssueLeaf(more: [TrustAnchorRetrievalTest.Aia([uri])]);
		TrustAnchorRetrievalTest.FakeRetriever retriever = new() { [uri] = relative.Encoded.ToArray() };
		using TrustAnchorCertificateValidator validator = new([new TrustAnchor(ca.Trust())], SignatureKey.ImportSubjectPublicKeyInfo) { Retriever = retriever };
		DateTimeOffset last = Now.AddDays(20);

		using (Assert.Multiple())
		{
			await AssertInvalid(await Validate(validator, [leaf], last), [CertificateValidationError.InvalidSignature], CertificatePathEnd.TrustAnchor, leaf, relative);
			await Assert.That(validator.TryUpdateLandmarks(log.CreateUpdate(Landmarks[..3], 8, ca), Now, out _)).IsTrue();
			await AssertValid(await Validate(validator, [leaf], last), leaf, relative);
			await AssertValid(await Validate(validator, [leaf], last), leaf, relative);
			await Assert.That(retriever.Requests.Count).IsEqualTo(2);

			retriever[uri] = intermediate.Certificate.Encoded.ToArray();
			await AssertValid(await Validate(validator, [leaf], last), leaf, relative);
			await AssertValid(await Validate(validator, [leaf], last.AddSeconds(1)), leaf, intermediate.Certificate);
			await Assert.That(retriever.Requests.Count).IsEqualTo(3);
		}
	}

	// An update without enough evidence, one that contradicts what is known, or one for what is no Merkle Tree CA leaves the validator as it was: it accepts and names what it did before, and takes the right update afterwards.
	[Test]
	public async Task ARefusedUpdateChangesNothing()
	{
		using Authority root = Authority.CreateRoot();
		using TestMerkleTreeAuthority ca = new();
		using TestMerkleTreeAuthority other = new("32473.3");
		using TestMerkleTreeCosigner mirror = new("32473.2", "Mirror");
		TestMerkleTreeLog log = new(ca, size: 12);
		TestMerkleTreeLog fork = new(ca, size: 5);
		fork.Add(LeafTemplate());
		fork.Grow(12);
		Certificate known = log.Issue(5, 4, 6);
		Certificate unknown = log.Issue(9, 8, 10);
		using TrustAnchorCertificateValidator validator = new([new TrustAnchor(ca.Trust(1, mirror)), new TrustAnchor(root.Certificate, other.Id)], SignatureKey.ImportSubjectPublicKeyInfo);

		using (Assert.Multiple())
		{
			await Assert.That(validator.TryUpdateLandmarks(log.CreateUpdate(Landmarks[..3], 8, ca, mirror), Now, out _)).IsTrue();

			foreach ((MerkleTreeLandmarkUpdate update, string expected) in ((MerkleTreeLandmarkUpdate, string)[])
			[
				(log.CreateUpdate(Landmarks, 12, ca), "The checkpoint of 12 entries, or a later one that a consistency proof ties to it, has valid signatures of cosigners of only 0 of the 1 other operators that the policy of the CA requires."),
				(log.CreateUpdate(Landmarks, 12, mirror), "The checkpoint of 12 entries, or a later one that a consistency proof ties to it, has no valid signature of the CA."),
				(log.CreateUpdate(Landmarks[..2], 12, ca, mirror), "The update ends with landmark 1, but landmark 2 of the log is known."),
				(fork.CreateUpdate(Landmarks, 12, ca, mirror), "The subtree [4, 6) of the update has another hash than the one that is known."),
				(new TestMerkleTreeLog(other, size: 12).CreateUpdate(Landmarks, 12, other, mirror), "The validator has no Merkle Tree CA with the ID 32473.3.")
			])
			{
				await Assert.That(validator.TryUpdateLandmarks(update, Now, out string? problem)).IsFalse().Because(expected);
				await Assert.That(problem).IsEqualTo(expected);
				await AssertValid(await Validate(validator, [known]), known);
				await AssertInvalid(await Validate(validator, [unknown]), [CertificateValidationError.InvalidSignature], CertificatePathEnd.TrustAnchor, unknown);
				await AssertIds(validator.GetTrustAnchorIds(Now), "32473.3", "32473.1.2.1.2");
			}

			await Assert.That(validator.TryUpdateLandmarks(log.CreateUpdate(Landmarks, 12, ca, mirror), Now, out _)).IsTrue();
			await AssertValid(await Validate(validator, [unknown]), unknown);
			await AssertIds(validator.GetTrustAnchorIds(Now), "32473.3", "32473.1.2.1.3");
		}
	}

	// Updates may run at the same time, and none of them is lost: the second one starts while the first one verifies a signature.
	[Test]
	public async Task AppliesConcurrentUpdatesOneAfterTheOther()
	{
		using TestMerkleTreeAuthority ca = new();
		MerkleTreeLandmarkUpdate first = new TestMerkleTreeLog(ca, 1, 8).CreateUpdate(Landmarks[..3], 8, ca);
		MerkleTreeLandmarkUpdate second = new TestMerkleTreeLog(ca, 2, 8).CreateUpdate(Landmarks[..3], 8, ca);
		TrustAnchorCertificateValidator? running = null;
		Task<bool?>? other = null;
		Thread? thread = null;
		int verifications = 0;
		KeyLog log = new()
		{
			OnVerify = () =>
			{
				if (Interlocked.Increment(ref verifications) is not 1)
				{
					return;
				}

				other = Task.Factory.StartNew(() =>
				{
					Volatile.Write(ref thread, Thread.CurrentThread);
					return running?.TryUpdateLandmarks(second, Now, out _);
				}, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);

				// Until it waits for the first one, or has ended because it does not.
				SpinWait.SpinUntil(() => other.IsCompleted || Volatile.Read(ref thread)?.ThreadState.HasFlag(ThreadState.WaitSleepJoin) is true, TimeSpan.FromSeconds(30));
			}
		};
		using TrustAnchorCertificateValidator validator = new([new TrustAnchor(ca.Trust())], log.Import);
		running = validator;

		using (Assert.Multiple())
		{
			await Assert.That(validator.TryUpdateLandmarks(first, Now, out _)).IsTrue();
			await Assert.That(other is null ? null : await other).IsTrue();
			await AssertIds(validator.GetTrustAnchorIds(Now), "32473.1.2.1.2", "32473.1.2.2.2");
		}
	}

	// Sec. 8.2.1 of the draft: the group of the latest active landmark of a log, which has the CA itself in it, or else the ID of the CA; nothing for a CA whose certificate is not valid.
	// The group has every active landmark up to the latest one, so it is not named while the validator lacks one of them: here landmark 1 of the last log, which had expired by the clock of the update.
	// The shorter IDs come first; the number 300 of a log takes two bytes.
	[Test]
	public async Task NamesTheLatestActiveLandmarkOfEachLog()
	{
		using Authority root = Authority.CreateRoot();
		using TestMerkleTreeAuthority expiring = new();
		using TestMerkleTreeAuthority lasting = new("32473.5");
		TestMerkleTreeLog first = new(expiring, size: 8);
		TestMerkleTreeLog second = new(expiring, 300, 8);
		TestMerkleTreeLog third = new(lasting, size: 8);
		Certificate certificate = expiring.CreateCertificate(change: static template => template with { NotAfter = Now.AddDays(15) });
		using TrustAnchorCertificateValidator validator = new([new TrustAnchor(lasting.Trust()), new TrustAnchor(root.Certificate, TrustAnchorId.Parse("32473.3")), new TrustAnchor(expiring.Trust(certificate))], SignatureKey.ImportSubjectPublicKeyInfo);

		using (Assert.Multiple())
		{
			await AssertIds(validator.GetTrustAnchorIds(Now), "32473.1", "32473.3", "32473.5");
			await Assert.That(validator.TryUpdateLandmarks(first.CreateUpdate(Landmarks[..3], 8, expiring), Now, out _)).IsTrue();
			await AssertIds(validator.GetTrustAnchorIds(Now), "32473.3", "32473.5", "32473.1.2.1.2");
			await Assert.That(validator.TryUpdateLandmarks(second.CreateUpdate(Landmarks[..2], 8, expiring), Now, out _)).IsTrue();
			await Assert.That(validator.TryUpdateLandmarks(third.CreateUpdate(Landmarks[..3], 8, lasting), Now.AddDays(11), out _)).IsTrue();
			await AssertIds(validator.GetTrustAnchorIds(Now), "32473.3", "32473.5", "32473.1.2.1.2", "32473.1.2.300.1");

			foreach ((Certificate leaf, Certificate[] end) in ((Certificate, Certificate[])[])[(first.Issue(5, 4, 6), [certificate]), (second.Issue(1, 0, 2), [certificate]), (third.Issue(5, 4, 6), [])])
			{
				await AssertValid(await Validate(validator, [leaf]), [leaf, .. end]);
			}

			await AssertIds(validator.GetTrustAnchorIds(Now.AddDays(10).AddMilliseconds(999)), "32473.3", "32473.5", "32473.1.2.1.2", "32473.1.2.300.1");
			await AssertIds(validator.GetTrustAnchorIds(Now.AddDays(10).AddSeconds(1)), "32473.3", "32473.1.2.1.2", "32473.5.2.1.2");
			await AssertIds(validator.GetTrustAnchorIds(Now.AddDays(15).AddSeconds(1)), "32473.3", "32473.5.2.1.2");
			await AssertIds(validator.GetTrustAnchorIds(Now.AddDays(20).AddSeconds(1)), "32473.3", "32473.5");
			await Assert.That(validator.TrustAnchorSubjects).IsEquivalentTo([root.Name], ByteMemoryComparer.Instance);
		}
	}

	// An ID has at most 32 bytes, of which that of this CA takes 28: the ID of a group takes 3 more for log 1, but 5 more for log 16384 and the next, whose own IDs still fit.
	[Test]
	public async Task NamesTheCAOnceForTheLogsWhoseGroupsHaveNoId()
	{
		using TestMerkleTreeAuthority ca = new(string.Join('.', Enumerable.Repeat("127", 28)));
		string id = ca.Id.ToString();
		using TrustAnchorCertificateValidator validator = new([new TrustAnchor(ca.Trust())], SignatureKey.ImportSubjectPublicKeyInfo);

		using (Assert.Multiple())
		{
			foreach ((int number, string[] ids) in ((int, string[])[])[(16384, [id]), (16385, [id]), (1, [id, $"{id}.2.1.2"])])
			{
				TestMerkleTreeLog log = new(ca, number, 8);
				Certificate leaf = log.Issue(5, 4, 6);

				await Assert.That(validator.TryUpdateLandmarks(log.CreateUpdate(Landmarks[..3], 8, ca), Now, out _)).IsTrue();
				await AssertValid(await Validate(validator, [leaf]), leaf);
				await AssertIds(validator.GetTrustAnchorIds(Now), ids);
			}
		}
	}

	// What makes a validator refuse the CA 32473.1 or its only cosigner 32473.2, by its policy or because its importer does not take the key, with the errors of what the CA issued and the reason that a caller reads.
	// A key of the CA whose size is refused or that is not imported verifies nothing, so that there is no error of the signature.
	public static IEnumerable<Func<(string Case, SignatureAlgorithm Authority, SignatureAlgorithm Cosigner, CertificateAlgorithmPolicy Policy, string? Unimported, CertificateValidationError[] Errors, string Reason)>> Refusals()
	{
		CertificateAlgorithmPolicy any = CertificateAlgorithmPolicy.Default;
		CertificateValidationError[] weak = [CertificateValidationError.WeakAlgorithm, CertificateValidationError.InvalidSignature];

		yield return () => ("the type of the key of the CA", SignatureAlgorithm.EcdsaSha256, SignatureAlgorithm.EcdsaSha256, new CertificateAlgorithmPolicy { IssuerKeyAlgorithms = [PublicKeyAlgorithm.EcP384] }, null, weak, "of the type EcP256, which the policy does not accept of an issuer.");
		yield return () => ("the algorithm of the CA", SignatureAlgorithm.EcdsaSha256, SignatureAlgorithm.EcdsaSha384, new CertificateAlgorithmPolicy { SignatureAlgorithms = [SignatureAlgorithm.EcdsaSha384] }, null, weak, "signs with EcdsaSha256, which the policy refuses.");
		yield return static () => ("the size of the key of the CA", SignatureAlgorithm.RsaPssSha256, SignatureAlgorithm.EcdsaSha256, new CertificateAlgorithmPolicy { MinRsaKeySize = 3072 }, null, [CertificateValidationError.WeakAlgorithm], "has an RSA key of 2048 bits");
		yield return () => ("the algorithm of the cosigner", SignatureAlgorithm.EcdsaSha256, SignatureAlgorithm.Ed25519, new CertificateAlgorithmPolicy { SignatureAlgorithms = [SignatureAlgorithm.EcdsaSha256] }, null, weak, "the cosigner 32473.2 signs with Ed25519, which the policy refuses.");
		yield return () => ("the size of the key of the cosigner", SignatureAlgorithm.EcdsaSha256, SignatureAlgorithm.RsaPssSha256, new CertificateAlgorithmPolicy { MinRsaKeySize = 3072 }, null, weak, "the cosigner 32473.2 has an RSA key of 2048 bits");
		yield return () => ("the import of the key of the CA", SignatureAlgorithm.EcdsaSha256, SignatureAlgorithm.EcdsaSha256, any, "32473.1", [CertificateValidationError.UnsupportedAlgorithm], "has a key that the validator cannot import");
		yield return () => ("the import of the key of the cosigner", SignatureAlgorithm.EcdsaSha256, SignatureAlgorithm.EcdsaSha256, any, "32473.2", [CertificateValidationError.UnsupportedAlgorithm, CertificateValidationError.InvalidSignature], "the cosigner 32473.2 has a key that the validator cannot import");
	}

	// Another validator, whose policy has only the algorithms of the two and the type of the key of the CA, accepts the same certificates and the same update.
	[Test]
	[MethodDataSource(nameof(Refusals))]
	public async Task RefusesWhatACAIssuesWhoseKeyOrCosignerItRefuses(string @case, SignatureAlgorithm authorityAlgorithm, SignatureAlgorithm cosignerAlgorithm, CertificateAlgorithmPolicy policy, string? unimported, CertificateValidationError[] errors, string reason)
	{
		using TestMerkleTreeAuthority ca = new(algorithm: authorityAlgorithm);
		using TestMerkleTreeCosigner mirror = new("32473.2", "Mirror", cosignerAlgorithm);
		TestMerkleTreeLog log = new(ca, size: 8);
		Certificate standalone = log.Issue(5, 4, 8, ca, mirror);
		Certificate relative = log.Issue(5, 4, 6);
		TrustAnchor authority = new(ca.Trust(1, mirror));
		MerkleTreeLandmarkUpdate update = log.CreateUpdate(Landmarks[..3], 8, ca, mirror);
		ReadOnlyMemory<byte> unimportedKey = ((TestMerkleTreeCosigner[])[ca, mirror]).SingleOrDefault(cosigner => cosigner.Id.ToString() == unimported)?.PublicKeyInfo.Encoded ?? default;
		using TrustAnchorCertificateValidator accepting = new([authority], SignatureKey.ImportSubjectPublicKeyInfo)
		{
			AlgorithmPolicy = new CertificateAlgorithmPolicy { SignatureAlgorithms = [authorityAlgorithm, cosignerAlgorithm], IssuerKeyAlgorithms = [ca.PublicKeyInfo.KeyAlgorithm] }
		};
		using TrustAnchorCertificateValidator refusing = new([authority], info => info.SequenceEqual(unimportedKey.Span) ? throw new NotSupportedException("Not this key.") : SignatureKey.ImportSubjectPublicKeyInfo(info)) { AlgorithmPolicy = policy };

		using (Assert.Multiple())
		{
			await Assert.That(accepting.TryUpdateLandmarks(update, Now, out _)).IsTrue();
			await Assert.That(refusing.TryUpdateLandmarks(update, Now, out string? problem)).IsFalse();
			await Assert.That(problem).Contains(reason);
			await AssertIds(accepting.GetTrustAnchorIds(Now), "32473.1.2.1.2");
			await Assert.That(refusing.GetTrustAnchorIds(Now)).IsEmpty();

			foreach (Certificate leaf in (Certificate[])[standalone, relative])
			{
				await AssertValid(await Validate(accepting, [leaf]), leaf);

				CertificateValidationResult refused = await Validate(refusing, [leaf]);
				await AssertInvalid(refused, errors, CertificatePathEnd.TrustAnchor, @case, [leaf]);
				await Assert.That(refused.Message.AsSpan().Count(reason)).IsEqualTo(1);
			}
		}
	}

	// Not even one of a CA that it does not know, for which it needs no key.
	[Test]
	public async Task TakesNoUpdateOnceItIsDisposed()
	{
		using TestMerkleTreeAuthority ca = new();
		using TestMerkleTreeAuthority unknown = new("32473.5");
		TrustAnchorCertificateValidator validator = new([new TrustAnchor(ca.Trust())], SignatureKey.ImportSubjectPublicKeyInfo);

		using (Assert.Multiple())
		{
			await Assert.That(() => validator.TryUpdateLandmarks(null!, Now, out _)).ThrowsExactly<ArgumentNullException>();
			validator.Dispose();

			foreach (TestMerkleTreeAuthority authority in (TestMerkleTreeAuthority[])[ca, unknown])
			{
				MerkleTreeLandmarkUpdate update = new TestMerkleTreeLog(authority, size: 8).CreateUpdate(Landmarks[..3], 8, authority);
				await Assert.That(() => validator.TryUpdateLandmarks(update, Now, out _)).ThrowsExactly<ObjectDisposedException>();
			}
		}
	}
}
