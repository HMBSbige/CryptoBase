using CryptoBase.X509;
using static CryptoBase.Tests.TestUtils;

namespace CryptoBase.Tests.X509;

public class DependencyTest
{
	[Test]
	public async Task ReferencesOnlyAbstractionsInternalAndTheBcl()
	{
		SkipUnlessJit();
		string[] references = [.. typeof(Certificate).Assembly.GetReferencedAssemblies().Select(static name => name.Name ?? "")];

		using (Assert.Multiple())
		{
			await Assert.That(references).Contains("CryptoBase.Abstractions");
			await Assert.That(references).All(static name => name is "CryptoBase.Abstractions" or "CryptoBase.Internal" || name.StartsWith("System.", StringComparison.Ordinal)).Because(string.Join(", ", references));
		}
	}
}
