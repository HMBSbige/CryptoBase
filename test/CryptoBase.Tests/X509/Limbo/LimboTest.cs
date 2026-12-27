using CryptoBase.Abstractions.Signatures;
using CryptoBase.Rsa;
using CryptoBase.Signatures;
using CryptoBase.X509;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Security.Cryptography.X509Certificates;
using static CryptoBase.Tests.X509.X509TestUtils;

namespace CryptoBase.Tests.X509.Limbo;

// Runs every x509-limbo testcase with TrustAnchorCertificateValidator and compares the results with the expected ones and the tolerances.
public class LimboTest
{
	private const string Success = "SUCCESS";
	private const string Failure = "FAILURE";
	private const string Skipped = "SKIPPED";

	// The features that the validator implements; a testcase with any other feature is skipped, whether limbo-schema.json knows it or not.
	// Skipped are pedantic-public-suffix-wildcard, pedantic-rfc5280, rfc5280-incompatible-with-webpki, pedantic-serial-number and pedantic-webpki-eku.
	private static readonly HashSet<string> SupportedFeatures = ["max-chain-depth", "denial-of-service", "has-mldsa", "pedantic-webpki-subscriber-key", "name-constraint-dn", "has-policy-constraints", "has-cert-policies", "no-cert-policies", "has-crl"];

	// The most that a denial-of-service testcase may take, which only a search without limits exceeds; generous for emulated and Debug runs.
	private static readonly TimeSpan DenialOfServiceTimeout = TimeSpan.FromSeconds(30);

	[Test]
	public async Task TestcasesHaveTheExpectedResults()
	{
		IReadOnlyList<LimboTestcase> testcases = LimboTestcases.All;
		Outcome?[] outcomes = new Outcome?[testcases.Count];
		long start = Stopwatch.GetTimestamp();

		// Leave the timed cases for the sequential pass, so no other testcase slows them.
		await Parallel.ForAsync(0, testcases.Count, async (index, token) =>
		{
			LimboTestcase testcase = testcases[index];
			if (!IsDenialOfService(testcase))
			{
				outcomes[index] = await EvaluateAsync(testcase, SignatureKey.ImportSubjectPublicKeyInfo, token);
			}
		});

		int conformant = 0;
		int skipped = 0;
		List<string> skippedCrlTestcases = [];
		List<string> tolerated = [];
		List<string> nonconformant = [];
		List<string> stale = [];

		foreach ((int index, LimboTestcase testcase) in testcases.Index())
		{
			Outcome outcome = outcomes[index] ?? await EvaluateWithTimeoutAsync(testcase);
			bool unexpectedSuccess = LimboTolerances.UnexpectedSuccesses.ContainsKey(testcase.Id);
			bool unexpectedFailure = LimboTolerances.UnexpectedFailures.ContainsKey(testcase.Id);

			if (outcome.Result is Skipped)
			{
				++skipped;

				if (testcase.Crls.Length > 0)
				{
					skippedCrlTestcases.Add(testcase.Id);
				}

				if (unexpectedSuccess || unexpectedFailure)
				{
					stale.Add($"{testcase.Id} is tolerated, but skipped: {outcome.Detail}");
				}
			}
			else if (outcome.Result == testcase.ExpectedResult)
			{
				++conformant;

				if (unexpectedSuccess || unexpectedFailure)
				{
					stale.Add($"{testcase.Id} is tolerated, but conformant.");
				}
			}
			else
			{
				bool allowed = unexpectedSuccess && outcome.Result is Success || unexpectedFailure && outcome.Result is Failure;
				(allowed ? tolerated : nonconformant).Add($"{testcase.Id}: expected {testcase.ExpectedResult}, got {outcome.Result}: {outcome.Detail}");
			}
		}

		TimeSpan elapsed = Stopwatch.GetElapsedTime(start);
		int run = testcases.Count - skipped;
		string summary = $"x509-limbo: {testcases.Count} testcases in {elapsed.TotalSeconds:F1} s: {conformant} conformant, {tolerated.Count + nonconformant.Count} nonconformant ({tolerated.Count} tolerated), {skipped} skipped; {100.0 * conformant / run:F2}% of those run conform.";
		Console.WriteLine(summary);

		foreach (string line in tolerated)
		{
			Console.WriteLine($"tolerated: {line}");
		}

		using (Assert.Multiple())
		{
			await Assert.That(nonconformant).IsEmpty().Because(string.Join(Environment.NewLine, nonconformant.Take(50)));
			await Assert.That(stale).IsEmpty().Because(string.Join(Environment.NewLine, stale));
			await Assert.That(testcases).Any(static testcase => testcase.Crls.Length > 0);
			await Assert.That(skippedCrlTestcases).IsEmpty().Because(string.Join(Environment.NewLine, skippedCrlTestcases));
		}
	}

	// Each tolerated id must name exactly one testcase and appear in one table only.
	[Test]
	public async Task ToleratedTestcasesExist()
	{
		HashSet<string> ids = [.. LimboTestcases.All.Select(static testcase => testcase.Id)];
		string[] tolerated = [.. LimboTolerances.UnexpectedSuccesses.Keys, .. LimboTolerances.UnexpectedFailures.Keys];

		using (Assert.Multiple())
		{
			await Assert.That(ids.Count).IsEqualTo(LimboTestcases.All.Count);
			await Assert.That(ids).IsSupersetOf(tolerated);
			await Assert.That(tolerated).HasDistinctItems();
			await Assert.That(LimboTolerances.UnexpectedSuccesses.Values.Concat(LimboTolerances.UnexpectedFailures.Values)).All(static reason => reason.Length > 0);
		}
	}

	// Testcases with an RSA key have the same outcomes with RsaKey, which SignatureKey imports, as with PlatformRsaKey, which takes the keys when the importer has no RSA.
	[Test]
	public async Task RsaTestcasesHaveTheSameOutcomesWithPlatformRsaKey()
	{
		LimboTestcase[] testcases = [.. LimboTestcases.All.Where(static testcase => !IsDenialOfService(testcase) && HasRsaKey(testcase))];
		ConcurrentBag<string> differences = [];

		await Parallel.ForEachAsync(testcases, async (testcase, token) =>
		{
			Outcome core = await EvaluateAsync(testcase, SignatureKey.ImportSubjectPublicKeyInfo, token);
			Outcome platform = await EvaluateAsync(testcase, ImportWithoutRsa, token);

			if (core != platform)
			{
				differences.Add($"{testcase.Id}: RsaKey: {core.Result}, {core.Detail}; PlatformRsaKey: {platform.Result}, {platform.Detail}");
			}
		});

		Console.WriteLine($"x509-limbo: {testcases.Length} testcases with an RSA key.");

		using (Assert.Multiple())
		{
			await Assert.That(testcases).IsNotEmpty();
			await Assert.That(differences).IsEmpty().Because(string.Join(Environment.NewLine, differences));
		}

		static ISignatureKey ImportWithoutRsa(ReadOnlySpan<byte> subjectPublicKeyInfo)
		{
			ISignatureKey key = SignatureKey.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo);

			if (key is RsaKey)
			{
				key.Dispose();
				throw new NotSupportedException("No RSA.");
			}

			return key;
		}
	}

	private static bool IsDenialOfService(LimboTestcase testcase)
	{
		return testcase.Features.Contains("denial-of-service") || testcase.Id.StartsWith("pathological::", StringComparison.Ordinal);
	}

	private static async Task<Outcome> EvaluateWithTimeoutAsync(LimboTestcase testcase)
	{
		long start = Stopwatch.GetTimestamp();
		using CancellationTokenSource timeout = new(DenialOfServiceTimeout);
		CancellationToken token = timeout.Token;
		Outcome outcome;

		try
		{
			outcome = await Task.Run(() => EvaluateAsync(testcase, SignatureKey.ImportSubjectPublicKeyInfo, token).AsTask(), token).WaitAsync(token);
		}
		catch (OperationCanceledException) when (token.IsCancellationRequested)
		{
			outcome = new Outcome("TIMEOUT", $"The validation took more than {DenialOfServiceTimeout.TotalSeconds} seconds.");
		}

		Console.WriteLine($"{testcase.Id}: {outcome.Result} in {Stopwatch.GetElapsedTime(start).TotalMilliseconds:F1} ms");
		return outcome;
	}

	// Whether a certificate of the testcase that decodes has an rsaEncryption or id-RSASSA-PSS key.
	private static bool HasRsaKey(LimboTestcase testcase)
	{
		return testcase.TrustedCerts.Concat(testcase.UntrustedIntermediates).Append(testcase.PeerCertificate).Any(static pem =>
		{
			try
			{
				return Certificate.DecodePem(pem).PublicKeyInfo.Algorithm.Oid is "1.2.840.113549.1.1.1" or "1.2.840.113549.1.1.10";
			}
			catch (ArgumentException)
			{
				return false;
			}
		});
	}

	private static async ValueTask<Outcome> EvaluateAsync(LimboTestcase testcase, Func<ReadOnlySpan<byte>, ISignatureKey> importPublicKey, CancellationToken cancellationToken)
	{
		if (testcase.Features.FirstOrDefault(static feature => !SupportedFeatures.Contains(feature)) is { } feature)
		{
			return new Outcome(Skipped, $"The feature {feature} is not supported.");
		}

		if (testcase.SignatureAlgorithms.Length > 0)
		{
			return new Outcome(Skipped, "Constraints on signature algorithms are not supported.");
		}

		(CertificateUsage usage, string purpose) = testcase.ValidationKind switch
		{
			"SERVER" => (CertificateUsage.ServerAuthentication, "serverAuth"),
			"CLIENT" => (CertificateUsage.ClientAuthentication, "clientAuth"),
			_ => (default, "")
		};

		// The validator checks only the usage that the validation kind implies, so the testcase may ask for that one alone.
		if (purpose.Length is 0 || testcase.ExtendedKeyUsage.Length > 1 || testcase.ExtendedKeyUsage is [var only] && only != purpose)
		{
			return new Outcome(Skipped, $"The validation kind {testcase.ValidationKind} with the extended key usages [{string.Join(", ", testcase.ExtendedKeyUsage)}] is not supported.");
		}

		Certificate peer;
		Certificate[] trusted;
		Certificate[] intermediates;
		CertificateRevocationList[] revocationLists;

		try
		{
			peer = Certificate.DecodePem(testcase.PeerCertificate);
			trusted = [.. testcase.TrustedCerts.Select(static pem => Certificate.DecodePem(pem))];
			intermediates = [.. testcase.UntrustedIntermediates.Select(static pem => Certificate.DecodePem(pem))];
			revocationLists = [.. testcase.Crls.Select(static pem => CertificateRevocationList.DecodePem(pem))];
		}
		catch (ArgumentException e)
		{
			return new Outcome(Failure, $"A certificate or CRL does not decode: {e.InnerException?.Message ?? e.Message}");
		}

		using TrustAnchorCertificateValidator validator = new(trusted, importPublicKey)
		{
			MaxPathLength = testcase.MaxChainDepth ?? 8,
			RevocationMode = revocationLists.Length > 0 ? X509RevocationMode.Offline : X509RevocationMode.NoCheck,
			RevocationLists = revocationLists
		};
		CertificateValidationContext context = new([peer, .. intermediates], usage)
		{
			HostName = usage is CertificateUsage.ServerAuthentication ? testcase.ExpectedPeerName?.Value : null,
			TimeProvider = new FixedTimeProvider(testcase.ValidationTime ?? new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero))
		};

		CertificateValidationResult result = await validator.ValidateAsync(context, cancellationToken);

		if (!result.IsValid)
		{
			return new Outcome(Failure, $"[{string.Join(", ", result.Errors)}] {result.PathEnd} after {result.Path.Count}: {result.Message}");
		}

		// The validator leaves the peer's key usage to the caller, so the harness checks it here.
		X509KeyUsageFlags required = testcase.KeyUsage.Aggregate(X509KeyUsageFlags.None, static (flags, name) => flags | KeyUsageOf(name));

		if (peer.KeyUsage is { } keyUsage && (keyUsage & required) != required)
		{
			return new Outcome(Failure, $"The key usage {keyUsage} lacks {required}.");
		}

		return new Outcome(Success, $"{result.Path.Count} certificates");
	}

	private static X509KeyUsageFlags KeyUsageOf(string name)
	{
		return name switch
		{
			"digitalSignature" => X509KeyUsageFlags.DigitalSignature,
			"contentCommitment" => X509KeyUsageFlags.NonRepudiation,
			"keyEncipherment" => X509KeyUsageFlags.KeyEncipherment,
			"dataEncipherment" => X509KeyUsageFlags.DataEncipherment,
			"keyAgreement" => X509KeyUsageFlags.KeyAgreement,
			"keyCertSign" => X509KeyUsageFlags.KeyCertSign,
			"cRLSign" => X509KeyUsageFlags.CrlSign,
			"encipherOnly" => X509KeyUsageFlags.EncipherOnly,
			"decipherOnly" => X509KeyUsageFlags.DecipherOnly,
			_ => throw new ArgumentOutOfRangeException(nameof(name), name, "The key usage is not defined.")
		};
	}

	private readonly record struct Outcome(string Result, string Detail);
}
