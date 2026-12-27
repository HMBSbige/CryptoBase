using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;

namespace CryptoBase.Tests;

internal static class TestVectorJson
{
	public static T ReadResource<T>(string fileName, JsonTypeInfo<T> typeInfo) where T : class
	{
		using Stream stream = TestUtils.OpenResource(fileName);
		return JsonSerializer.Deserialize(stream, typeInfo) ?? throw new JsonException($"{fileName} is empty.");
	}

	public static T ReadSubmodule<T>(string path, JsonTypeInfo<T> typeInfo) where T : class
	{
		try
		{
			using FileStream stream = File.OpenRead(path);
			return JsonSerializer.Deserialize(stream, typeInfo) ?? throw new JsonException($"{path} is empty.");
		}
		catch (IOException e) when (e is FileNotFoundException or DirectoryNotFoundException)
		{
			throw new FileNotFoundException($"Test vectors '{path}' were not found. Run 'git submodule update --init'.", path, e);
		}
	}

	internal sealed class HexConverter : JsonConverter<byte[]>
	{
		public override byte[] Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
		{
			if (reader is { TokenType: JsonTokenType.String, HasValueSequence: false, ValueIsEscaped: false })
			{
				return Convert.FromHexString(reader.ValueSpan);
			}

			return Convert.FromHexString(reader.GetString() ?? throw new JsonException("Expected a hexadecimal string."));
		}

		public override void Write(Utf8JsonWriter writer, byte[] value, JsonSerializerOptions options)
		{
			throw new NotSupportedException();
		}
	}
}
