using CryptoBase.Abstractions;
using CryptoBase.Hashes;
using CryptoBase.Internal;
using CryptoBase.IO;
using CryptoBase.Signatures;
using CryptoBase.X509;
using System.Reflection;

namespace CryptoBase.Tests;

internal static class LibraryAssemblies
{
	public static Assembly Abstractions => typeof(IDerKey).Assembly;
	public static Assembly Internal => typeof(CpuIdUtils).Assembly;
	public static Assembly Hashes => typeof(HashAlgorithm<>).Assembly;
	public static Assembly Main => typeof(SignatureKey).Assembly;
	public static Assembly IO => typeof(HashStream).Assembly;
	public static Assembly X509 => typeof(Certificate).Assembly;

	public static IEnumerable<Type> CoreTypes => Main.ExportedTypes.Concat(Hashes.ExportedTypes);

	public static IEnumerable<Type> AllTypes => CoreTypes.Concat(Abstractions.ExportedTypes).Concat(IO.ExportedTypes).Concat(X509.ExportedTypes);
}
