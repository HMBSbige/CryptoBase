using System.Diagnostics.CodeAnalysis;

namespace CryptoBase.Hashes;

[StackTraceHidden]
internal static class XofGuard
{
	[MethodImpl(MethodImplOptions.AggressiveInlining)]
	public static void ThrowIfReading([DoesNotReturnIf(true)] bool reading)
	{
		if (reading)
		{
			ThrowReading();
		}
	}

	[DoesNotReturn]
	private static void ThrowReading()
	{
		throw new InvalidOperationException("This operation is not supported once the output has started reading; call Reset first.");
	}
}
