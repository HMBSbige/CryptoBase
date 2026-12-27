using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;

namespace CryptoBase.Tests.Wycheproof;

internal static partial class WycheproofVectors
{
	private static readonly string VectorsDirectory = TestUtils.SubmodulePath("WycheproofTestVectors");

	public static IEnumerable<string> RsaSignatureFiles()
	{
		return Directory.EnumerateFiles(VectorsDirectory, "rsa_*_test.json")
			.Select(static path => Path.GetFileName(path))
			.Where(static name => name.StartsWith("rsa_signature_", StringComparison.Ordinal) || name.StartsWith("rsa_pss_", StringComparison.Ordinal) || IsRsaSigningFile(name))
			.Order(StringComparer.Ordinal);
	}

	public static IEnumerable<RsaSignatureTestVector> LoadRsaSignatures(string fileName)
	{
		return IsRsaSigningFile(fileName)
			? Load<RsaSignTestGroup, RsaSignatureTestVector>(fileName)
			: Load<RsaVerifyTestGroup, RsaSignatureTestVector>(fileName);
	}

	private static bool IsRsaSigningFile(string fileName)
	{
		return fileName.EndsWith("_sig_gen_test.json", StringComparison.Ordinal);
	}

	public static IEnumerable<T> Load<T>(string fileName) where T : WycheproofTestVector
	{
		return Load<WycheproofTestGroup<T>, T>(fileName);
	}

	// For files whose groups hold what their tests share, such as a key.
	public static IEnumerable<T> Load<TGroup, T>(string fileName) where TGroup : WycheproofTestGroup<T> where T : WycheproofTestVector
	{
		if (VectorsJsonContext.Default.GetTypeInfo(typeof(GroupFile<TGroup>)) is not JsonTypeInfo<GroupFile<TGroup>> typeInfo)
		{
			throw new NotSupportedException($"{typeof(TGroup)} is not registered in {nameof(VectorsJsonContext)}.");
		}

		GroupFile<TGroup> file = TestVectorJson.ReadSubmodule(Path.Combine(VectorsDirectory, fileName), typeInfo);
		string source = Path.GetFileNameWithoutExtension(fileName);
		return file.TestGroups.SelectMany(static group => group.Tests, (group, test) => group.Complete(test, source));
	}

	private sealed record GroupFile<TGroup>(TGroup[] TestGroups);

	[JsonSourceGenerationOptions
	(
		JsonSerializerDefaults.Web,
		RespectNullableAnnotations = true,
		RespectRequiredConstructorParameters = true,
		UseStringEnumConverter = true,
		Converters = [typeof(TestVectorJson.HexConverter)]
	)]
	[JsonSerializable(typeof(GroupFile<WycheproofTestGroup<AeadTestVector>>))]
	[JsonSerializable(typeof(GroupFile<WycheproofTestGroup<IndCpaTestVector>>))]
	[JsonSerializable(typeof(GroupFile<WycheproofTestGroup<MacTestVector>>))]
	[JsonSerializable(typeof(GroupFile<WycheproofTestGroup<HkdfTestVector>>))]
	[JsonSerializable(typeof(GroupFile<WycheproofTestGroup<ChunkedEncryptionTestVector>>))]
	[JsonSerializable(typeof(GroupFile<WycheproofTestGroup<ECCurveTestVector>>))]
	[JsonSerializable(typeof(GroupFile<WycheproofTestGroup<EcdhEcpointTestVector>>))]
	[JsonSerializable(typeof(GroupFile<WycheproofTestGroup<EcdhTestVector>>))]
	[JsonSerializable(typeof(GroupFile<WycheproofTestGroup<XdhTestVector>>))]
	[JsonSerializable(typeof(GroupFile<WycheproofTestGroup<MLKemTestVector>>))]
	[JsonSerializable(typeof(GroupFile<WycheproofTestGroup<MLKemEncapsTestVector>>))]
	[JsonSerializable(typeof(GroupFile<WycheproofTestGroup<MLKemKeyGenTestVector>>))]
	[JsonSerializable(typeof(GroupFile<WycheproofTestGroup<MLKemDecapsValidationTestVector>>))]
	[JsonSerializable(typeof(GroupFile<KmacTestGroup>))]
	[JsonSerializable(typeof(GroupFile<StreamCipherTestGroup>))]
	[JsonSerializable(typeof(GroupFile<HpkeTestGroup>))]
	[JsonSerializable(typeof(GroupFile<HpkeSequenceTestGroup>))]
	[JsonSerializable(typeof(GroupFile<EcdsaVerifyTestGroup>))]
	[JsonSerializable(typeof(GroupFile<EddsaVerifyTestGroup>))]
	[JsonSerializable(typeof(GroupFile<RsaSignTestGroup>))]
	[JsonSerializable(typeof(GroupFile<RsaVerifyTestGroup>))]
	[JsonSerializable(typeof(GroupFile<RsaOaepTestGroup>))]
	[JsonSerializable(typeof(GroupFile<MLDsaVerifyTestGroup>))]
	[JsonSerializable(typeof(GroupFile<MLDsaSignSeedTestGroup>))]
	[JsonSerializable(typeof(GroupFile<MLDsaSignNoSeedTestGroup>))]
	private sealed partial class VectorsJsonContext : JsonSerializerContext;
}
