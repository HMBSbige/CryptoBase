using CryptoBase.Kdf;

namespace CryptoBase.Tests.Kdf.Argon2;

[InheritsTests]
public class Argon2iTest() : Argon2DeriveKeyTest(Argon2Type.Argon2i)
{
	protected override void DeriveKey(ReadOnlySpan<byte> password, ReadOnlySpan<byte> salt, Span<byte> destination, Argon2Parameters parameters, ReadOnlySpan<byte> secret, ReadOnlySpan<byte> associatedData, int maxDegreeOfParallelism)
	{
		Argon2i.DeriveKey(password, salt, destination, parameters, secret, associatedData, maxDegreeOfParallelism);
	}
}
