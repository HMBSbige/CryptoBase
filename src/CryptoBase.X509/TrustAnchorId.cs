using System.Diagnostics.CodeAnalysis;
using System.Globalization;

namespace CryptoBase.X509;

/// <summary>
/// Represents a trust anchor ID (draft-ietf-tls-trust-anchor-ids-08, Sec. 4), a short name of a trust anchor or of a group of trust anchors: an object identifier relative to 1.3.6.1.4.1, the arc of the Private Enterprise Numbers, such as 32473.1 for 1.3.6.1.4.1.32473.1.
/// </summary>
/// <remarks>
/// <para>
/// An ID tells a peer which certificates its counterpart accepts, such as in the trust_anchors extension of TLS, so that it chooses one of them.
/// It says nothing about whether an anchor is trusted: a validator does, from its trust anchors alone.
/// </para>
/// <para>
/// The components of an ID may be of any size; its binary representation has 1 to 32 bytes.
/// Two IDs are equal if their binary representations are, which is how a requested ID selects a certification path of that very ID; <see cref="TrustAnchorIdPattern.Contains" /> is how it selects one as a group.
/// Instances are immutable, so they may be used concurrently.
/// </para>
/// </remarks>
public sealed record TrustAnchorId
{
	// TrustAnchorID is opaque<1..32> (Sec. 4).
	internal const int MaxLength = 32;

	// At most three decimal digits per byte and a period between components.
	internal const int MaxTextLength = 4 * MaxLength - 1;

	// id-rdna-trustAnchorID (Sec. 4.1).
	private const string AttributeOid = "1.3.6.1.5.5.7.25.3";

	// What the DER of a Name has before the contents of the RELATIVE-OID: the tags and the lengths of the four values around them, and the attribute type, of 10 bytes.
	// Each length takes one byte, as none is greater than 48.
	private const int NamePrefixLength = 18;

	// The tag of the RELATIVE-OID, the last byte but one of the prefix.
	private const byte ValueTag = (byte)UniversalTagNumber.RelativeObjectIdentifier;

	private TrustAnchorId(ReadOnlyMemory<byte> encoded)
	{
		Encoded = encoded;
	}

	/// <summary>
	/// Gets the binary representation of the ID, the contents of the DER encoding of its RELATIVE-OID, as TLS carries it.
	/// </summary>
	public ReadOnlyMemory<byte> Encoded { get; }

	/// <summary>
	/// Decodes the binary representation of a trust anchor ID.
	/// </summary>
	/// <param name="source">The contents of the DER encoding of a RELATIVE-OID, 1 to 32 bytes, each component in the fewest bytes; the instance holds a copy.</param>
	/// <returns>The ID.</returns>
	/// <exception cref="ArgumentException"><paramref name="source" /> is not a trust anchor ID.</exception>
	public static TrustAnchorId Decode(ReadOnlySpan<byte> source)
	{
		return TryDecode(source, out TrustAnchorId? id) ? id : throw new ArgumentException("The value is not the binary representation of a trust anchor ID.", nameof(source));
	}

	/// <summary>
	/// Decodes a trust anchor ID in dotted decimal, such as 32473.1.
	/// </summary>
	/// <param name="value">The components in ASCII decimal digits without leading zeros, separated by periods, with nothing before or after.</param>
	/// <returns>The ID.</returns>
	/// <exception cref="FormatException"><paramref name="value" /> is not a trust anchor ID in dotted decimal, or is one whose binary representation is longer than 32 bytes.</exception>
	public static TrustAnchorId Parse(ReadOnlySpan<char> value)
	{
		return TryParse(value, out TrustAnchorId? id) ? id : throw new FormatException("The value is not a trust anchor ID in dotted decimal.");
	}

	/// <summary>
	/// Decodes a trust anchor ID in dotted decimal, as <see cref="Parse" /> does.
	/// </summary>
	/// <param name="value">The ID in dotted decimal.</param>
	/// <param name="id">When this method returns <see langword="true" />, the ID; otherwise, <see langword="null" />.</param>
	/// <returns><see langword="true" /> if <paramref name="value" /> is a trust anchor ID; otherwise, <see langword="false" />.</returns>
	public static bool TryParse(ReadOnlySpan<char> value, [NotNullWhen(true)] out TrustAnchorId? id)
	{
		Span<byte> encoded = stackalloc byte[MaxLength];
		Span<byte> remaining = encoded;

		foreach (Range component in value.Split('.'))
		{
			if (!Base128Integer.TryParse(value[component], ref remaining))
			{
				id = null;
				return false;
			}
		}

		id = new TrustAnchorId(encoded.Slice(0, encoded.Length - remaining.Length).ToArray());
		return true;
	}

	/// <summary>
	/// Reads the trust anchor ID that a PKIX distinguished name is (Sec. 4.1 of the draft), such as the subject of a certification authority that the ID names.
	/// </summary>
	/// <param name="name">The DER-encoded Name, such as <see cref="Certificate.Subject" />.</param>
	/// <param name="id">When this method returns <see langword="true" />, the ID; otherwise, <see langword="null" />.</param>
	/// <returns><see langword="true" /> if <paramref name="name" /> is one relative distinguished name of one attribute, id-rdna-trustAnchorID, whose value is a trust anchor ID; otherwise, <see langword="false" />.</returns>
	public static bool TryDecodeName(ReadOnlySpan<byte> name, [NotNullWhen(true)] out TrustAnchorId? id)
	{
		// DER has one encoding of each Name, so a Name is that of an ID if and only if the ID that it ends with encodes to it.
		// The tag rules out almost any other Name before an ID is made of its end.
		if (name.Length > NamePrefixLength && name[NamePrefixLength - 2] is ValueTag && TryDecode(name.Slice(NamePrefixLength), out id) && id.WriteName().EncodedValueEquals(name))
		{
			return true;
		}

		id = null;
		return false;
	}

	/// <summary>
	/// Encodes the ID as a PKIX distinguished name (Sec. 4.1 of the draft): one relative distinguished name of one attribute, id-rdna-trustAnchorID, whose value is the RELATIVE-OID.
	/// </summary>
	/// <returns>The DER-encoded Name.</returns>
	public byte[] EncodeName()
	{
		return WriteName().Encode();
	}

	private AsnWriter WriteName()
	{
		AsnWriter writer = new(AsnEncodingRules.DER);

		using (writer.PushSequence())
		using (writer.PushSetOf())
		using (writer.PushSequence())
		{
			writer.WriteObjectIdentifier(AttributeOid);

			// AsnWriter has no method for a RELATIVE-OID.
			Span<byte> value = stackalloc byte[2 + MaxLength];
			value[0] = ValueTag;
			value[1] = (byte)Encoded.Length;
			Encoded.Span.CopyTo(value.Slice(2));
			writer.WriteEncodedValue(value.Slice(0, 2 + Encoded.Length));
		}

		return writer;
	}

	/// <summary>
	/// Determines whether another ID has the same binary representation.
	/// </summary>
	/// <param name="other">The other ID, or <see langword="null" />.</param>
	/// <returns><see langword="true" /> if the IDs are equal; otherwise, <see langword="false" />.</returns>
	public bool Equals([NotNullWhen(true)] TrustAnchorId? other)
	{
		return other is not null && ByteMemoryComparer.Instance.Equals(Encoded, other.Encoded);
	}

	/// <inheritdoc />
	public override int GetHashCode()
	{
		return ByteMemoryComparer.Instance.GetHashCode(Encoded);
	}

	/// <summary>
	/// Returns the ID in dotted decimal, such as 32473.1.
	/// </summary>
	/// <returns>The components in decimal, separated by periods, which <see cref="Parse" /> decodes to an equal ID.</returns>
	public override string ToString()
	{
		return Format(stackalloc char[MaxTextLength]).ToString();
	}

	internal ReadOnlySpan<char> Format(Span<char> destination)
	{
		Debug.Assert(destination.Length >= MaxTextLength);
		int length = 0;
		ReadOnlySpan<byte> remaining = Encoded.Span;

		while (Base128Integer.TryRead(ref remaining, out ReadOnlySpan<byte> component))
		{
			if (length > 0)
			{
				destination[length++] = '.';
			}

			if (!Base128Integer.Decode(component).TryFormat(destination.Slice(length), out int written, provider: CultureInfo.InvariantCulture))
			{
				throw new ArgumentException("The destination is too short.", nameof(destination));
			}

			length += written;
		}

		return destination.Slice(0, length);
	}

	// The order of byte strings that has the shorter first, and those of one length byte by byte.
	// It is that of integers in base 128 (Sec. 5.3.1), and that in which an MTCProof has the IDs of its cosigners (draft-ietf-plants-merkle-tree-certs-09, Sec. 6.2), which need not be trust anchor IDs.
	internal static int Compare(ReadOnlySpan<byte> left, ReadOnlySpan<byte> right)
	{
		return left.Length != right.Length ? left.Length.CompareTo(right.Length) : left.SequenceCompareTo(right);
	}

	// The ID with components appended, or null if it would have more than MaxLength bytes.
	internal TrustAnchorId? Append(params ReadOnlySpan<ulong> components)
	{
		Span<byte> encoded = stackalloc byte[MaxLength];
		Encoded.Span.CopyTo(encoded);
		Span<byte> remaining = encoded.Slice(Encoded.Length);

		foreach (ulong component in components)
		{
			if (!Base128Integer.TryWrite(component, ref remaining))
			{
				return null;
			}
		}

		return new TrustAnchorId(encoded.Slice(0, encoded.Length - remaining.Length).ToArray());
	}

	// Whether the ID is arc or lies under it.
	// The last byte of a component is the only one below 0x80, so an ID that starts with the bytes of arc starts with its components.
	internal bool IsWithin(TrustAnchorId arc)
	{
		return Encoded.Span.StartsWith(arc.Encoded.Span);
	}

	private static bool TryDecode(ReadOnlySpan<byte> source, [NotNullWhen(true)] out TrustAnchorId? id)
	{
		ReadOnlySpan<byte> remaining = source;
		bool valid = source.Length is > 0 and <= MaxLength;

		while (valid && !remaining.IsEmpty)
		{
			valid = Base128Integer.TryRead(ref remaining, out _);
		}

		id = valid ? new TrustAnchorId(source.ToArray()) : null;
		return id is not null;
	}
}
