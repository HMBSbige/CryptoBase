using System.Diagnostics.CodeAnalysis;
using System.Text;

namespace CryptoBase.X509;

/// <summary>
/// Represents a trust anchor ID pattern (draft-ietf-tls-trust-anchor-ids-08, Sec. 5.3.1), the IDs of the trust anchor groups that hold the anchor of a certification path: a range for each component of an ID, such as 32473.{123-456}.{789-}.
/// </summary>
/// <remarks>
/// <para>
/// The peer that authenticates itself with a certification path has the ID of the path's trust anchor and the patterns of its groups, which the certification authority gives it.
/// The path matches a requested ID that equals the ID of the anchor, as <see cref="TrustAnchorId.Equals(TrustAnchorId)" /> has it, or that a pattern contains, as <see cref="Contains" /> has it.
/// A pattern stands for the IDs of groups, and not for those of the anchors in them, so the two are not interchangeable.
/// </para>
/// <para>
/// The bounds of a range may be of any size; the binary representation has at most 255 bytes.
/// The pattern of no components, whose binary representation and text are empty, is valid but contains no ID, and so is one with a range whose lower bound is greater than the upper.
/// Instances are immutable, so they may be used concurrently.
/// </para>
/// </remarks>
public sealed record TrustAnchorIdPattern
{
	// TrustAnchorIDPattern is opaque<0..2^8-1> (Sec. 7.2).
	private const int MaxLength = byte.MaxValue;

	// An upper bound of this one byte is infinite; no integer starts with it.
	private const byte Infinity = 0x80;

	private TrustAnchorIdPattern(ReadOnlyMemory<byte> encoded)
	{
		Encoded = encoded;
	}

	/// <summary>
	/// Gets the binary representation of the pattern: the lower and the upper bound of each component, in order.
	/// </summary>
	public ReadOnlyMemory<byte> Encoded { get; }

	/// <summary>
	/// Decodes the binary representation of a trust anchor ID pattern.
	/// </summary>
	/// <param name="source">The lower and the upper bound of each component, in order, each in base 128 in the fewest bytes, or 0x80 for an upper bound that is infinite, at most 255 bytes in all; the instance holds a copy.</param>
	/// <returns>The pattern.</returns>
	/// <exception cref="ArgumentException"><paramref name="source" /> is not a trust anchor ID pattern.</exception>
	public static TrustAnchorIdPattern Decode(ReadOnlySpan<byte> source)
	{
		ReadOnlySpan<byte> remaining = source;
		bool valid = source.Length <= MaxLength;

		while (valid && !remaining.IsEmpty)
		{
			valid = TryReadRange(ref remaining, out _, out _);
		}

		return valid ? new TrustAnchorIdPattern(source.ToArray()) : throw new ArgumentException("The value is not the binary representation of a trust anchor ID pattern.", nameof(source));
	}

	/// <summary>
	/// Decodes a trust anchor ID pattern in text, such as 32473.{123-456}.{789-}.
	/// </summary>
	/// <param name="value">For each component, separated by periods, the one number if its bounds are equal, and otherwise a range in braces, <c>{min-max}</c>, or <c>{min-}</c> without an upper bound; the numbers are in ASCII decimal digits without leading zeros.</param>
	/// <returns>The pattern.</returns>
	/// <exception cref="FormatException"><paramref name="value" /> is not a trust anchor ID pattern in text, or is one whose binary representation is longer than 255 bytes.</exception>
	public static TrustAnchorIdPattern Parse(ReadOnlySpan<char> value)
	{
		return TryParse(value, out TrustAnchorIdPattern? pattern) ? pattern : throw new FormatException("The value is not a trust anchor ID pattern.");
	}

	/// <summary>
	/// Decodes a trust anchor ID pattern in text, as <see cref="Parse" /> does.
	/// </summary>
	/// <param name="value">The pattern in text.</param>
	/// <param name="pattern">When this method returns <see langword="true" />, the pattern; otherwise, <see langword="null" />.</param>
	/// <returns><see langword="true" /> if <paramref name="value" /> is a trust anchor ID pattern; otherwise, <see langword="false" />.</returns>
	public static bool TryParse(ReadOnlySpan<char> value, [NotNullWhen(true)] out TrustAnchorIdPattern? pattern)
	{
		Span<byte> encoded = stackalloc byte[MaxLength];
		Span<byte> remaining = encoded;

		// Split has one empty component for the empty pattern, which has none.
		if (!value.IsEmpty)
		{
			foreach (Range component in value.Split('.'))
			{
				if (!TryParseRange(value[component], ref remaining))
				{
					pattern = null;
					return false;
				}
			}
		}

		pattern = new TrustAnchorIdPattern(encoded.Slice(0, encoded.Length - remaining.Length).ToArray());
		return true;
	}

	/// <summary>
	/// Determines whether the pattern contains the ID of a trust anchor group.
	/// </summary>
	/// <param name="id">The ID, such as one that a peer requests.</param>
	/// <returns><see langword="true" /> if the ID has as many components as the pattern, each within its bounds, both included; otherwise, <see langword="false" />.</returns>
	/// <exception cref="ArgumentNullException"><paramref name="id" /> is <see langword="null" />.</exception>
	public bool Contains(TrustAnchorId id)
	{
		ArgumentNullException.ThrowIfNull(id);
		ReadOnlySpan<byte> components = id.Encoded.Span;
		ReadOnlySpan<byte> ranges = Encoded.Span;

		while (Base128Integer.TryRead(ref components, out ReadOnlySpan<byte> component))
		{
			if (!TryReadRange(ref ranges, out ReadOnlySpan<byte> min, out ReadOnlySpan<byte> max) || TrustAnchorId.Compare(component, min) < 0 || max is not [Infinity] && TrustAnchorId.Compare(component, max) > 0)
			{
				return false;
			}
		}

		return ranges.IsEmpty;
	}

	/// <summary>
	/// Determines whether another pattern has the same binary representation.
	/// </summary>
	/// <param name="other">The other pattern, or <see langword="null" />.</param>
	/// <returns><see langword="true" /> if the patterns are equal; otherwise, <see langword="false" />.</returns>
	public bool Equals([NotNullWhen(true)] TrustAnchorIdPattern? other)
	{
		return other is not null && ByteMemoryComparer.Instance.Equals(Encoded, other.Encoded);
	}

	/// <inheritdoc />
	public override int GetHashCode()
	{
		return ByteMemoryComparer.Instance.GetHashCode(Encoded);
	}

	/// <summary>
	/// Returns the pattern in text, such as 32473.{123-456}.{789-}.
	/// </summary>
	/// <returns>The text, which <see cref="Parse" /> decodes to an equal pattern.</returns>
	public override string ToString()
	{
		StringBuilder text = new();
		ReadOnlySpan<byte> remaining = Encoded.Span;

		while (TryReadRange(ref remaining, out ReadOnlySpan<byte> min, out ReadOnlySpan<byte> max))
		{
			text.Append(text.Length > 0 ? "." : "");

			if (min.SequenceEqual(max))
			{
				text.Append(Base128Integer.Format(min));
			}
			else
			{
				text.Append('{').Append(Base128Integer.Format(min)).Append('-').Append(max is [Infinity] ? "" : Base128Integer.Format(max)).Append('}');
			}
		}

		return text.ToString();
	}

	// Removes the range at the start of source.
	// max is the one byte Infinity for a range without an upper bound.
	private static bool TryReadRange(ref ReadOnlySpan<byte> source, out ReadOnlySpan<byte> min, out ReadOnlySpan<byte> max)
	{
		max = default;

		if (!Base128Integer.TryRead(ref source, out min))
		{
			return false;
		}

		if (source is not [Infinity, ..])
		{
			return Base128Integer.TryRead(ref source, out max);
		}

		max = source.Slice(0, 1);
		source = source.Slice(1);
		return true;
	}

	// Writes the range at the start of destination, and removes the bytes that it takes there.
	private static bool TryParseRange(ReadOnlySpan<char> text, ref Span<byte> destination)
	{
		ReadOnlySpan<char> min = text;
		ReadOnlySpan<char> max = text;

		if (text is ['{', .. ReadOnlySpan<char> range, '}'])
		{
			int separator = range.IndexOf('-');

			if (separator < 0)
			{
				return false;
			}

			min = range.Slice(0, separator);
			max = range.Slice(separator + 1);

			// Equal bounds are written as the one number, so that a pattern has one text.
			if (min.SequenceEqual(max))
			{
				return false;
			}
		}

		if (!Base128Integer.TryParse(min, ref destination))
		{
			return false;
		}

		if (!max.IsEmpty)
		{
			return Base128Integer.TryParse(max, ref destination);
		}

		if (destination.IsEmpty)
		{
			return false;
		}

		destination[0] = Infinity;
		destination = destination.Slice(1);
		return true;
	}
}
