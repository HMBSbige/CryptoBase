using System.Text.Json;
using System.Text.Json.Serialization;

namespace CryptoBase.Tests.X509.Limbo;

// The testcases of x509-limbo (https://github.com/C2SP/x509-limbo), from the limbo.json of the submodule, read once.
// Only the fields that the harness uses are read; limbo-schema.json describes them all.
internal static partial class LimboTestcases
{
	public static IReadOnlyList<LimboTestcase> All { get; } = Load();

	private static LimboTestcase[] Load()
	{
		LimboFile file = TestVectorJson.ReadSubmodule(TestUtils.SubmodulePath("X509LimboTestcases"), LimboJsonContext.Default.LimboFile);
		return file.Version is 1 ? file.Testcases : throw new JsonException($"limbo.json has version {file.Version}, not 1.");
	}

	private sealed record LimboFile(int Version, LimboTestcase[] Testcases);

	[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.SnakeCaseLower, RespectNullableAnnotations = true, RespectRequiredConstructorParameters = true)]
	[JsonSerializable(typeof(LimboFile))]
	private sealed partial class LimboJsonContext : JsonSerializerContext;
}

internal sealed class LimboTestcase
{
	public required string Id { get; init; }

	public string[] Features { get; init; } = [];

	public required string ValidationKind { get; init; }

	public required string[] TrustedCerts { get; init; }

	public required string[] UntrustedIntermediates { get; init; }

	public required string PeerCertificate { get; init; }

	public DateTimeOffset? ValidationTime { get; init; }

	public required string[] SignatureAlgorithms { get; init; }

	public required string[] KeyUsage { get; init; }

	public required string[] ExtendedKeyUsage { get; init; }

	public required string ExpectedResult { get; init; }

	public LimboPeerName? ExpectedPeerName { get; init; }

	public int? MaxChainDepth { get; init; }

	public string[] Crls { get; init; } = [];
}

internal sealed record LimboPeerName(string Value);
