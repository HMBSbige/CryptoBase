using CryptoBase.Abstractions.Signatures;

namespace CryptoBase.Tests.Signatures;

public class SignatureAlgorithmTest
{
	[Test]
	public async Task EveryMemberHasItsOwnValue()
	{
		await Assert.That(Enum.GetValues<SignatureAlgorithm>()).HasDistinctItems();
	}
}
