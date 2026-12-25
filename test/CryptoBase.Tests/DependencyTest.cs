using System.Reflection;
using static CryptoBase.Tests.TestUtils;
using Library = CryptoBase.Tests.LibraryAssemblies;

namespace CryptoBase.Tests;

public class DependencyTest
{
	[Test]
	public async Task EachLibraryReferencesOnlyItsDependenciesAndTheBcl()
	{
		SkipUnlessJit();

		using (Assert.Multiple())
		{
			await AssertReferences(Library.Abstractions);
			await AssertReferences(Library.Internal);
			await AssertReferences(Library.Hashes, Library.Abstractions, Library.Internal);
			await AssertReferences(Library.Main, Library.Abstractions, Library.Internal, Library.Hashes);
			await AssertReferences(Library.IO, Library.Abstractions);
			await AssertReferences(Library.X509, Library.Abstractions, Library.Internal, Library.Hashes);
		}
	}

	[Test]
	public async Task InternalExportsNoPublicTypes()
	{
		SkipUnlessJit();

		await Assert.That(Library.Internal.ExportedTypes).IsEmpty();
	}

	private static async Task AssertReferences(Assembly assembly, params Assembly[] dependencies)
	{
		IEnumerable<string?> references = assembly.GetReferencedAssemblies()
			.Select(static name => name.Name)
			.Where(static name => name?.StartsWith("System.", StringComparison.Ordinal) is not true);
		await Assert.That(references).IsEquivalentTo(dependencies.Select(static dependency => dependency.GetName().Name))
			.Because($"{assembly.GetName().Name} must reference exactly the listed libraries apart from the BCL");
	}
}
