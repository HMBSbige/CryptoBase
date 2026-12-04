using System.Buffers;
using System.Text;

namespace CryptoBase.X509;

// An Internet mail address: Mailbox = Local-part "@" Domain (RFC 5321, Sec. 4.1.2), whose domain is a mail domain in ASCII; an address literal is not supported.
// LocalPart is the Dot-string or Quoted-string as written, and Content its content, without the quotes and the backslashes that quote a character: the same mailbox either way (RFC 5322, Sec. 3.2.4).
internal readonly record struct Mailbox(string LocalPart, string Content, string Domain)
{
	// atext (RFC 5322, Sec. 3.2.3).
	private static readonly SearchValues<char> AtomCharacters = SearchValues.Create("!#$%&'*+-/0123456789=?ABCDEFGHIJKLMNOPQRSTUVWXYZ^_`abcdefghijklmnopqrstuvwxyz{|}~");

	// qtextSMTP (RFC 5321, Sec. 4.1.2): the printable ASCII characters but DQUOTE and the backslash.
	private static readonly SearchValues<char> QuotedCharacters = SearchValues.Create(" !#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[]^_`abcdefghijklmnopqrstuvwxyz{|}~");

	private static readonly Asn1Tag OtherNameValueTag = new(TagClass.ContextSpecific, 0, true);

	// id-on-SmtpUTF8Mailbox (RFC 9598, Sec. 3), the contents of its OBJECT IDENTIFIER.
	private static ReadOnlySpan<byte> SmtpUtf8MailboxOid => [0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x08, 0x09];

	// An rfc822Name or the value of an emailAddress attribute, in ASCII alone.
	public static Mailbox? Parse(string value)
	{
		return Split(value, out ReadOnlySpan<char> localPart, out ReadOnlySpan<char> domain) && HostName.IsMailDomain(domain) && ReadContent(localPart, utf8: false) is { } content
			? Create(localPart, content, domain.ToString())
			: null;
	}

	// An address from outside a certificate, such as that of a message, with a Dot-string whose characters beyond ASCII RFC 6531, Sec. 3.3, allows, and a domain whose labels that are not ASCII HostName.ToAscii converts (RFC 9598, Sec. 5).
	public static Mailbox? ParseAddress(string value)
	{
		if (value is ['"', ..] || !Split(value, out ReadOnlySpan<char> localPart, out ReadOnlySpan<char> domain) || ReadContent(localPart, utf8: true) is not { } content)
		{
			return null;
		}

		return HostName.ToAscii(domain.ToString()) is { } ascii && HostName.IsMailDomain(ascii) ? new Mailbox(content, content, ascii) : null;
	}

	// Whether the contents of an OtherName SEQUENCE, whose type-id GeneralName.Read has checked, are of type id-on-SmtpUTF8Mailbox;
	// mailbox is then its value, SmtpUTF8Mailbox ::= UTF8String (SIZE (1..MAX)), or null if that is not a mailbox as RFC 9598, Sec. 3, allows in one:
	// without a byte order mark, with a character beyond ASCII in the local part, as an address in ASCII must be an rfc822Name, and with a domain in lowercase of A-labels and NR-LDH labels, which is not converted.
	public static bool TryReadSmtpUtf8Mailbox(ReadOnlyMemory<byte> otherName, out Mailbox? mailbox)
	{
		DerReader reader = new(otherName);
		mailbox = null;

		if (!reader.ReadObjectIdentifierContents().Span.SequenceEqual(SmtpUtf8MailboxOid))
		{
			return false;
		}

		try
		{
			ReadOnlySpan<byte> value = reader.ReadExplicit(OtherNameValueTag).GetRemaining().Span;
			string text = AsnDecoder.ReadCharacterString(value, AsnEncodingRules.DER, UniversalTagNumber.UTF8String, out int consumed);

			if (consumed == value.Length && !reader.HasData && text is not ['\uFEFF', ..] && Split(text, out ReadOnlySpan<char> localPart, out ReadOnlySpan<char> domain)
				&& !Ascii.IsValid(localPart) && IsSmtpUtf8Domain(domain) && ReadContent(localPart, utf8: true) is { } content)
			{
				mailbox = Create(localPart, content, domain.ToString());
			}
		}
		catch (AsnContentException)
		{
		}

		return true;
	}

	// Whether this address of a certificate is reference, comparing local parts as written, as RFC 5280, Sec. 7.5, and RFC 9598, Sec. 5, do: a quoted one matches none, as reference has a Dot-string.
	public bool Matches(Mailbox reference)
	{
		return LocalPart == reference.LocalPart && Ascii.EqualsIgnoreCase(Domain, reference.Domain);
	}

	// Local-part "@" Domain, split at the last "@", as a domain holds none.
	private static bool Split(string value, out ReadOnlySpan<char> localPart, out ReadOnlySpan<char> domain)
	{
		int at = value.LastIndexOf('@');
		localPart = value.AsSpan(0, Math.Max(at, 0));
		domain = value.AsSpan(at + 1);
		return at >= 0;
	}

	// The content of Local-part = Dot-string / Quoted-string, whose characters beyond ASCII are allowed if utf8 is set (RFC 6531, Sec. 3.3), or null if localPart is not one.
	private static string? ReadContent(ReadOnlySpan<char> localPart, bool utf8)
	{
		return localPart is ['"', ..] ? Unquote(localPart, utf8) : IsDotString(localPart, utf8) ? localPart.ToString() : null;
	}

	// A Dot-string is its own content, so the two share one string.
	private static Mailbox Create(ReadOnlySpan<char> localPart, string content, string domain)
	{
		return new Mailbox(localPart is ['"', ..] ? localPart.ToString() : content, content, domain);
	}

	// Dot-string = Atom *("." Atom), Atom = 1*atext.
	private static bool IsDotString(ReadOnlySpan<char> value, bool utf8)
	{
		foreach (Range atom in value.Split('.'))
		{
			if (value[atom].IsEmpty || !IsText(value[atom], AtomCharacters, utf8))
			{
				return false;
			}
		}

		return true;
	}

	// The content of Quoted-string = DQUOTE *QcontentSMTP DQUOTE, QcontentSMTP = qtextSMTP / quoted-pairSMTP, quoted-pairSMTP = "\" %d32-126, without the quotes and the backslashes of the quoted pairs, or null if value is not one.
	private static string? Unquote(ReadOnlySpan<char> value, bool utf8)
	{
		if (value is not ['"', .. var rest, '"'])
		{
			return null;
		}

		StringBuilder content = new(rest.Length);

		while (true)
		{
			int backslash = rest.IndexOf('\\');
			ReadOnlySpan<char> text = backslash < 0 ? rest : rest.Slice(0, backslash);

			if (!IsText(text, QuotedCharacters, utf8))
			{
				return null;
			}

			content.Append(text);

			if (backslash < 0)
			{
				return content.ToString();
			}

			if (rest.Slice(backslash + 1) is not [>= ' ' and <= '~' and var quoted, ..])
			{
				return null;
			}

			content.Append(quoted);
			rest = rest.Slice(backslash + 2);
		}
	}

	// Whether value holds the ASCII characters of allowed alone or, if utf8 is set, also scalar values beyond ASCII, UTF8-non-ascii (RFC 6531, Sec. 3.3).
	private static bool IsText(ReadOnlySpan<char> value, SearchValues<char> allowed, bool utf8)
	{
		for (int i = value.IndexOfAnyExcept(allowed); i >= 0; i = value.IndexOfAnyExcept(allowed))
		{
			if (!utf8 || Rune.DecodeFromUtf16(value.Slice(i), out Rune rune, out int length) is not OperationStatus.Done || rune.IsAscii)
			{
				return false;
			}

			value = value.Slice(i + length);
		}

		return true;
	}

	// A mail domain in lowercase (RFC 9598, Sec. 3).
	private static bool IsSmtpUtf8Domain(ReadOnlySpan<char> domain)
	{
		return HostName.IsMailDomain(domain) && !domain.ContainsAnyInRange('A', 'Z');
	}
}
