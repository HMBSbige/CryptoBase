using CryptoBase.Abstractions;
using CryptoBase.Abstractions.Ciphers;
using System.Buffers.Binary;
using System.Diagnostics;
using System.Formats.Asn1;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace CryptoBase.Tests;

public static class TestUtils
{
	public const byte DestinationSentinel = 0xA5;

	public static byte[] CreateDeterministicSource(int length)
	{
		byte[] source = new byte[length];

		for (int i = 0; i < source.Length; ++i)
		{
			source[i] = (byte)(i * 131 + length * 17 + 7);
		}

		return source;
	}

	public static byte[] Concat(ReadOnlySpan<byte> first, ReadOnlySpan<byte> second)
	{
		return [.. first, .. second];
	}

	public static byte[] Flip(byte[] source, int index)
	{
		byte[] flipped = (byte[])source.Clone();
		flipped[index] ^= (byte)(1 << index % 8);
		return flipped;
	}

	// A reference counts as zero when it is null; MemoryMarshal.AsBytes would refuse a struct that holds one.
	public static bool IsZero<T>(in T value) where T : struct
	{
		return !MemoryMarshal.CreateReadOnlySpan(ref Unsafe.As<T, byte>(ref Unsafe.AsRef(in value)), Unsafe.SizeOf<T>()).ContainsAnyExcept((byte)0);
	}

	public static void PrepareDestination(Span<byte> destination)
	{
		destination.Fill(DestinationSentinel);
	}

	public static void SkipUnlessThreadInterruptSupported(bool required = true)
	{
		Skip.When(required && OperatingSystem.IsWindows() && !RuntimeFeature.IsDynamicCodeSupported && Environment.Version.Major == 10, "Thread.Interrupt is not supported on Windows with .NET 10 Native AOT.");
	}

	public static bool ConsumePendingInterrupt()
	{
		try
		{
			Thread.Sleep(0);
			return false;
		}
		catch (ThreadInterruptedException)
		{
			return true;
		}
	}

	public static void SkipUnlessOptimized<T>()
	{
		Skip.When(typeof(T).Assembly.GetCustomAttribute<DebuggableAttribute>()?.IsJITOptimizerDisabled is true, "The implementation is not optimized.");
	}

	// Native AOT keeps of a type only the interfaces and members that compiled code uses, and of an assembly no references, so the checks of what the assemblies declare run on the JIT.
	public static void SkipUnlessJit()
	{
		Skip.When(!RuntimeFeature.IsDynamicCodeSupported, "Native AOT keeps only the metadata that compiled code uses.");
	}

	public static void SkipUnlessSupported(IKernelCase kernel)
	{
		if (!kernel.IsSupported)
		{
			Skip.Test($"{kernel} is not supported here.");
		}
	}

	public static Type[] GenericTestTypes(MemberInfo test)
	{
		return [.. test.GetCustomAttributes<GenerateGenericTestAttribute>().Select(static attribute => attribute.TypeArguments.Single())];
	}

	// A generic type definition stands for every construction of it.
	public static Type[] ImplementationsOf(Type interfaceType)
	{
		return interfaceType.Assembly.GetTypes().Where(type => type is { IsInterface: false, IsAbstract: false } && (interfaceType.IsGenericTypeDefinition ? type.GetInterfaces().Any(i => i.IsGenericType && i.GetGenericTypeDefinition() == interfaceType) : type.IsAssignableTo(interfaceType))).ToArray();
	}

	public static byte[] CreateGuardedBuffer(int offset, int length, int tailLength = 11)
	{
		byte[] buffer = new byte[offset + length + tailLength];
		PrepareDestination(buffer);
		return buffer;
	}

	public static byte[] CreateGuardedBuffer(int offset, ReadOnlySpan<byte> payload)
	{
		byte[] buffer = CreateGuardedBuffer(offset, payload.Length);
		payload.CopyTo(buffer.AsSpan().Slice(offset));
		return buffer;
	}

	public static byte[] ShortBuffer(int length, int shortfall)
	{
		return CreateGuardedBuffer(0, Math.Max(0, length - shortfall), 0);
	}

	public static byte[] Resize(byte[] source, int delta)
	{
		byte[] resized = new byte[source.Length + delta];
		source.AsSpan(0, Math.Min(source.Length, resized.Length)).CopyTo(resized);
		return resized;
	}

	// A DER TLV with a one-byte tag around the concatenated contents.
	public static byte[] Tlv(byte tag, params byte[][] contents)
	{
		int length = contents.Sum(static content => content.Length);
		List<byte> encoded = [tag];

		if (length < 0x80)
		{
			encoded.Add((byte)length);
		}
		else
		{
			Span<byte> buffer = stackalloc byte[sizeof(int)];
			BinaryPrimitives.WriteInt32BigEndian(buffer, length);
			ReadOnlySpan<byte> lengthBytes = buffer.TrimStart((byte)0);
			encoded.Add((byte)(0x80 | lengthBytes.Length));
			encoded.AddRange(lengthBytes);
		}

		foreach (byte[] content in contents)
		{
			encoded.AddRange(content);
		}

		return [.. encoded];
	}

	public static byte[] Sequence(params byte[][] contents)
	{
		return Tlv(0x30, contents);
	}

	public static byte[] Oid(string oid)
	{
		AsnWriter writer = new(AsnEncodingRules.DER);
		writer.WriteObjectIdentifier(oid);
		return writer.Encode();
	}

	public static byte[] ExportSubjectPublicKeyInfo(IDerKey key)
	{
		byte[] encoding = new byte[key.SubjectPublicKeyInfoLength];
		key.ExportSubjectPublicKeyInfo(encoding);
		return encoding;
	}

	public static byte[] ExportPkcs8PrivateKey(IDerKey key)
	{
		byte[] encoding = new byte[key.Pkcs8PrivateKeyLength];
		key.ExportPkcs8PrivateKey(encoding);
		return encoding;
	}

	public static string SubmodulePath(string key)
	{
		return typeof(TestUtils).Assembly.GetCustomAttributes<AssemblyMetadataAttribute>().SingleOrDefault(attribute => attribute.Key == key)?.Value ?? throw new InvalidOperationException($"The path for '{key}' is not set.");
	}

	public static Stream OpenResource(string file)
	{
		return typeof(TestUtils).Assembly.GetManifestResourceStream(file) ?? throw new FileNotFoundException($"'{file}' is not embedded.", file);
	}

	// The text of an embedded file, such as the PEM of an example of an RFC.
	public static string ReadResource(string file)
	{
		using Stream stream = OpenResource(file);
		using StreamReader reader = new(stream);
		return reader.ReadToEnd();
	}

	public static async Task AssertOutput(byte[] destination, byte[] expected, int written)
	{
		using (Assert.Multiple())
		{
			await Assert.That(written).IsEqualTo(expected.Length);
			await AssertOutputCore(destination, expected);
		}
	}

	public static Task AssertOutput(byte[] destination, byte[] expected)
	{
		return AssertOutput(destination, 0, expected);
	}

	public static async Task AssertOutput(byte[] destination, int offset, byte[] expected)
	{
		using (Assert.Multiple())
		{
			await AssertOutputCore(destination, expected, offset);
		}
	}

	public static async Task AssertWrites(byte[] expected, Action<Span<byte>> write)
	{
		byte[] destination = CreateGuardedBuffer(1, expected.Length, 1);
		write(destination.AsSpan(1, expected.Length));
		await AssertOutput(destination, 1, expected);
	}

	private static async Task AssertOutputCore(byte[] destination, byte[] expected, int offset = 0)
	{
		await Assert.That(destination.AsMemory(offset, expected.Length)).IsEquivalentTo(expected, CollectionOrdering.Matching);
		await Assert.That(destination.AsMemory(0, offset)).All(static value => value is DestinationSentinel);
		await Assert.That(destination.AsMemory(offset + expected.Length)).All(static value => value is DestinationSentinel);
	}

	public static async Task VerifyStreamVector(IStreamCipher crypto, byte[] source, byte[] expected)
	{
		using (crypto)
		{
			byte[] actual = new byte[source.Length];
			crypto.Xor(source, actual);
			await Assert.That(actual).IsEquivalentTo(expected, CollectionOrdering.Matching);
		}
	}

	public static async Task AssertBytesEqual(ReadOnlyMemory<byte> actual, ReadOnlyMemory<byte> expected)
	{
		int matching = actual.Span.CommonPrefixLength(expected.Span);

		using (Assert.Multiple())
		{
			await Assert.That(actual.Length).IsEqualTo(expected.Length);
			await Assert.That(matching).IsEqualTo(Math.Min(actual.Length, expected.Length));
		}
	}
}
