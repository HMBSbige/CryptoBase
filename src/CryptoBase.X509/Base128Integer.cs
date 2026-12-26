using System.Globalization;
using System.Numerics;

namespace CryptoBase.X509;

// A non-negative integer of any size as X.690, Sec. 8.19.2, encodes it: 7 bits to a byte, the most significant first, in the fewest bytes, with the high bit set in all of them but the last.
// So are the components of a trust anchor ID and the bounds of a trust anchor ID pattern encoded.
internal static class Base128Integer
{
	// Removes the integer at the start of source, as draft-ietf-tls-trust-anchor-ids-08, Sec. 5.3.1, has it.
	// Returns false, with nothing removed, if there is none, it has a leading zero, or it does not end within source.
	public static bool TryRead(ref ReadOnlySpan<byte> source, out ReadOnlySpan<byte> value)
	{
		int last = source.IndexOfAnyInRange<byte>(0x00, 0x7F);

		if (last < 0 || source[0] is 0x80)
		{
			value = default;
			return false;
		}

		value = source.Slice(0, last + 1);
		source = source.Slice(last + 1);
		return true;
	}

	// Writes the integer at the start of destination, and removes the bytes that it takes there.
	// Returns false, with nothing written, if it does not fit.
	public static bool TryWrite(BigInteger value, ref Span<byte> destination)
	{
		int length = Math.Max(1, (int)((value.GetBitLength() + 6) / 7));

		if (length > destination.Length)
		{
			return false;
		}

		for (int i = length - 1; i >= 0; --i)
		{
			destination[i] = (byte)(value & 0x7F | 0x80);
			value >>= 7;
		}

		destination[length - 1] &= 0x7F;
		destination = destination.Slice(length);
		return true;
	}

	// As TryWrite, for an integer in ASCII decimal digits without leading zeros.
	// An integer of n bytes is below 128^n, so it has at most 3n digits.
	// Longer text is refused before it is converted, which would take time in the square of its length.
	public static bool TryParse(ReadOnlySpan<char> text, ref Span<byte> destination)
	{
		if (text.Length > 3 * destination.Length || text is [] or ['0', _, ..] || text.ContainsAnyExceptInRange('0', '9'))
		{
			return false;
		}

		return TryWrite(BigInteger.Parse(text, NumberStyles.None, CultureInfo.InvariantCulture), ref destination);
	}

	public static BigInteger Decode(ReadOnlySpan<byte> value)
	{
		BigInteger number = BigInteger.Zero;

		foreach (byte b in value)
		{
			number = number << 7 | b & 0x7F;
		}

		return number;
	}

	public static string Format(ReadOnlySpan<byte> value)
	{
		return Decode(value).ToString(CultureInfo.InvariantCulture);
	}
}
