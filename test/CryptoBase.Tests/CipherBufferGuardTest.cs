using CryptoBase.Internal;

namespace CryptoBase.Tests;

public class CipherBufferGuardTest
{
	[Test]
	public Task SourceDestinationOverlapRejectsOverlapsExceptAtTheSameStart()
	{
		return ByteSpansTest.AssertEveryPair(static (source, destination) =>
		{
			bool shouldReject = source.Overlaps(destination, out int offset) && offset is not 0;

			try
			{
				CipherBufferGuard.SourceDestinationOverlap(source, destination);
				return !shouldReject;
			}
			catch (ArgumentException exception) when (exception.ParamName is "destination")
			{
				return shouldReject;
			}
		});
	}
}
