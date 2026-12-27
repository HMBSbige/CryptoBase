using System.Text.Json;
using System.Text.Json.Serialization;

namespace CryptoBase.Tests.X509.Limbo;

// The testcases of x509-limbo (https://github.com/C2SP/x509-limbo), from the limbo.json of the submodule, read once.
// Only the fields that the harness uses are read; limbo-schema.json describes them all.
internal static partial class LimboTestcases
{
	private static readonly Lazy<LimboFile> Data = new(Load);

	public static IReadOnlyList<LimboTestcase> All => Data.Value.Testcases;

	private static LimboFile Load()
	{
		LimboFile file = TestVectorJson.ReadSubmodule(TestUtils.SubmodulePath("X509LimboTestcases"), LimboJsonContext.Default.LimboFile);
		return file.Version is 1 ? file : throw new JsonException($"limbo.json has version {file.Version}, not 1.");
	}

	[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.SnakeCaseLower)]
	[JsonSerializable(typeof(LimboFile))]
	private sealed partial class LimboJsonContext : JsonSerializerContext;
}

internal sealed class LimboFile
{
	public int Version { get; init; }

	public LimboTestcase[] Testcases { get; init; } = [];
}

internal sealed class LimboTestcase
{
	public string Id { get; init; } = "";

	public string[] Features { get; init; } = [];

	public string ValidationKind { get; init; } = "";

	public string[] TrustedCerts { get; init; } = [];

	public string[] UntrustedIntermediates { get; init; } = [];

	public string PeerCertificate { get; init; } = "";

	public DateTimeOffset? ValidationTime { get; init; }

	public string[] SignatureAlgorithms { get; init; } = [];

	public string[] KeyUsage { get; init; } = [];

	public string[] ExtendedKeyUsage { get; init; } = [];

	public string ExpectedResult { get; init; } = "";

	public LimboPeerName? ExpectedPeerName { get; init; }

	public int? MaxChainDepth { get; init; }

	public string[] Crls { get; init; } = [];
}

internal sealed class LimboPeerName
{
	public string Value { get; init; } = "";
}
