using CryptoBase.X509;
using System.Text.RegularExpressions;
using static CryptoBase.Tests.TestUtils;

namespace CryptoBase.Tests.X509;

public partial class TrustAnchorIdTest
{
	private const string AttributeOid = "1.3.6.1.5.5.7.25.3";

	// 2^224-1, the greatest component of 32 bytes.
	private const string Greatest = "26959946667150639794667015087019630673637144422540572481103610249215";

	private const string OnesOf32Bytes = "1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1";

	// The IDs of draft-ietf-tls-trust-anchor-ids-08, Sec. 4 and App. B, and of draft-ietf-plants-merkle-tree-certs-09, Secs. 8.2 and 8.2.1, and the limits of an encoding.
	[Test]
	[Arguments("81fd5901", "32473.1")]
	[Arguments("81fd59", "32473")]
	[Arguments("00", "0")]
	[Arguments("81fd597b8615", "32473.123.789")]
	[Arguments("81fd59822c8704", "32473.300.900")]
	[Arguments("81fd598348868d1f", "32473.456.99999")]
	[Arguments("81fd59834881ffffffffffffffff7f", "32473.456.18446744073709551615")]
	[Arguments("81fd59834882808080808080808000", "32473.456.18446744073709551616")]
	[Arguments("81fd597b", "32473.123")]
	[Arguments("81fd597b861500", "32473.123.789.0")]
	[Arguments("81fd5a7b8615", "32474.123.789")]
	[Arguments("81fd5983748615", "32473.500.789")]
	[Arguments("81fd597b853c", "32473.123.700")]
	[Arguments("81fd5982808080808080808001", "32473.18446744073709551617")]
	[Arguments("81fd5982808080808080808002", "32473.18446744073709551618")]
	[Arguments("81fd5982808080808080808003", "32473.18446744073709551619")]
	[Arguments("81fd5902", "32473.2")]
	[Arguments("81fd5982808080808080808000", "32473.18446744073709551616")]
	[Arguments("81fd5982808080808080808004", "32473.18446744073709551620")]
	[Arguments("81fd596401082a", "32473.100.1.8.42")]
	[Arguments("81fd596402082a", "32473.100.2.8.42")]
	[Arguments("7f810000", "127.128.0")]
	[Arguments("ff7f818000", "16383.16384")]
	[Arguments("83ffffffffffffffffffffffffffffffffff7f", "340282366920938463463374607431768211455")]
	[Arguments("84808080808080808080808080808080808000", "340282366920938463463374607431768211456")]
	[Arguments("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", Greatest)]
	[Arguments("0101010101010101010101010101010101010101010101010101010101010101", OnesOf32Bytes)]
	[Arguments("7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f", "127.127.127.127.127.127.127.127.127.127.127.127.127.127.127.127.127.127.127.127.127.127.127.127.127.127.127.127.127.127.127.127")]
	public async Task HasABinaryRepresentationAndAText(string hex, string text)
	{
		TrustAnchorId decoded = TrustAnchorId.Decode(Convert.FromHexString(hex));
		TrustAnchorId parsed = TrustAnchorId.Parse(text);

		using (Assert.Multiple())
		{
			await Assert.That(Convert.ToHexStringLower(decoded.Encoded.Span)).IsEqualTo(hex);
			await Assert.That(decoded.ToString()).IsEqualTo(text);
			await Assert.That(Convert.ToHexStringLower(parsed.Encoded.Span)).IsEqualTo(hex);
			await Assert.That(parsed).IsEqualTo(decoded);
		}
	}

	// The invalid IDs of App. B are the first two.
	[Test]
	[Arguments("8081fd597b8615")]
	[Arguments("81fd597b8695")]
	[Arguments("")]
	[Arguments("80")]
	[Arguments("8000")]
	[Arguments("81")]
	[Arguments("81fd598001")]
	[Arguments("010101010101010101010101010101010101010101010101010101010101010101")]
	[Arguments("818080808080808080808080808080808080808080808080808080808080808000")]
	public async Task DecodeRefusesWhatIsNoId(string hex)
	{
		await Assert.That(() => TrustAnchorId.Decode(Convert.FromHexString(hex))).ThrowsExactly<ArgumentException>().WithParameterName("source");
	}

	public static IEnumerable<Func<string>> InvalidTexts()
	{
		yield return static () => "+1";
		yield return static () => "-1";
		yield return static () => "32473.-0";
		yield return static () => " 32473.1";
		yield return static () => "32473.1\n";
		yield return static () => "32473. 1";
		yield return static () => "32473.1\0";
		yield return static () => "32,473.1";
		yield return static () => "32_473.1";
		yield return static () => "0x1";
		yield return static () => "1e3";
		yield return static () => "oid/1.3.6.1.4.1.32473.1";

		// Digits that are not ASCII: Arabic-Indic, fullwidth, and a superscript.
		yield return static () => "\u0663.1";
		yield return static () => "\uFF11";
		yield return static () => "1\u00B2";

		// One byte too many: a component more, 2^224, and a component of two bytes after 31.
		yield return static () => OnesOf32Bytes + ".1";
		yield return static () => "26959946667150639794667015087019630673637144422540572481103610249216";
		yield return static () => OnesOf32Bytes + "28";
	}

	[Test]
	[MethodDataSource(nameof(InvalidTexts))]
	public async Task ParseRefusesWhatIsNoId(string text)
	{
		using (Assert.Multiple())
		{
			await Assert.That(TrustAnchorId.TryParse(text, out TrustAnchorId? id)).IsFalse();
			await Assert.That(id).IsNull();
			await Assert.That(() => TrustAnchorId.Parse(text)).ThrowsExactly<FormatException>();
		}
	}

	// The conversion of so many digits would allocate, and takes time in the square of their number.
	[Test]
	public async Task RefusesLongTextWithoutConvertingIt()
	{
		string id = new('9', 1 << 20);
		string pattern = $"{{{id}-}}";
		bool parsed = Parses(id, pattern);
		long before = GC.GetAllocatedBytesForCurrentThread();
		parsed |= Parses(id, pattern);
		long allocated = GC.GetAllocatedBytesForCurrentThread() - before;

		using (Assert.Multiple())
		{
			await Assert.That(parsed).IsFalse();
			await Assert.That(allocated).IsZero();
		}

		static bool Parses(string id, string pattern)
		{
			return TrustAnchorId.TryParse(id, out _) | TrustAnchorIdPattern.TryParse(pattern, out _);
		}
	}

	// The grammar of the text, against every string of up to eight of the characters that matter to it.
	[Test]
	public async Task ParsesExactlyTheCanonicalText()
	{
		List<string> differences = [];

		foreach (string text in AllStrings("01.", 8))
		{
			bool parsed = TrustAnchorId.TryParse(text, out TrustAnchorId? id);

			if (parsed != Text.IsMatch(text) || parsed && id?.ToString() != text)
			{
				differences.Add(text);
			}
		}

		await Assert.That(differences).IsEmpty();
	}

	// The name of the certification authority 32473.1 of the demo of the IETF PLANTS WG, github.com/ietf-plants-wg/merkle-tree-certs, tag draft-ietf-plants-merkle-tree-certs-09 (commit f99228887d21c084b004465ef4c6cabbf6c4b968),
	// whose attribute is that of the example of draft-ietf-tls-trust-anchor-ids-08, Sec. 4.1, 1.3.6.1.5.5.7.25.3=#0d0481fd5901.
	[Test]
	[Arguments("32473.1", "30143112301006082b060105050719030d0481fd5901")]
	[Arguments("0", "3011310f300d06082b060105050719030d0100")]
	[Arguments(Greatest, "3030312e302c06082b060105050719030d20ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")]
	public async Task HasAName(string text, string hex)
	{
		TrustAnchorId id = TrustAnchorId.Parse(text);

		using (Assert.Multiple())
		{
			await Assert.That(Convert.ToHexStringLower(id.EncodeName())).IsEqualTo(hex);
			await Assert.That(TrustAnchorId.TryDecodeName(Convert.FromHexString(hex), out TrustAnchorId? decoded)).IsTrue();
			await Assert.That(decoded).IsEqualTo(id);
		}
	}

	public static IEnumerable<Func<(string Case, byte[] Name)>> OtherNames()
	{
		yield return static () => ("nothing", []);
		yield return static () => ("an empty Name", Sequence());
		yield return static () => ("an empty relative name", Sequence(Tlv(0x31)));
		yield return static () => ("an attribute without a value", Sequence(Tlv(0x31, Sequence(Oid(AttributeOid)))));
		yield return static () => ("a common name", Sequence(Tlv(0x31, Sequence(Oid("2.5.4.3"), Tlv(0x0C, "32473.1"u8.ToArray())))));
		yield return static () => ("another attribute type of the same length", Sequence(Tlv(0x31, Sequence(Oid("1.3.6.1.5.5.7.25.1"), RelativeOid))));
		yield return static () => ("another attribute type of another length", Sequence(Tlv(0x31, Sequence(Oid("1.3.6.1.5.5.7.25"), RelativeOid))));

		yield return static () => ("an OBJECT IDENTIFIER", Name(Tlv(0x06, Id)));
		yield return static () => ("an OCTET STRING", Name(Tlv(0x04, Id)));
		yield return static () => ("a UTF8String", Name(Tlv(0x0C, "32473.1"u8.ToArray())));
		yield return static () => ("a constructed RELATIVE-OID", Name(Tlv(0x2D, Id)));
		yield return static () => ("an implicitly tagged RELATIVE-OID", Name(Tlv(0x8D, Id)));

		yield return static () => ("an empty value", Name(Tlv(0x0D)));
		yield return static () => ("33 bytes", Name(Tlv(0x0D, Enumerable.Repeat((byte)0x01, 33).ToArray())));
		yield return static () => ("200 bytes", Name(Tlv(0x0D, Enumerable.Repeat((byte)0x01, 200).ToArray())));
		yield return static () => ("a component with a leading zero", Name(Tlv(0x0D, [0x81, 0xFD, 0x59, 0x80, 0x01])));
		yield return static () => ("a truncated component", Name(Tlv(0x0D, [0x81, 0xFD, 0x59, 0x81])));

		yield return static () => ("two relative names", Sequence(Tlv(0x31, Attribute), Tlv(0x31, Attribute)));
		yield return static () => ("two attributes in the relative name", Sequence(Tlv(0x31, Attribute, Attribute)));
		yield return static () => ("two values in the attribute", Name(RelativeOid, RelativeOid));
		yield return static () => ("a SEQUENCE for the SET", Sequence(Sequence(Attribute)));

		yield return static () => ("data after the Name", [.. Name(RelativeOid), 0x05, 0x00]);
		yield return static () => ("data after the relative name", Sequence(Tlv(0x31, Attribute), [0x05, 0x00]));
		yield return static () => ("data after the attribute", Sequence(Tlv(0x31, Attribute, [0x05, 0x00])));
		yield return static () => ("data after the value", Name(RelativeOid, [0x05, 0x00]));
		yield return static () => ("a truncated Name", Name(RelativeOid)[..^1]);
		yield return static () => ("a Name truncated after the tag of the value", Name(RelativeOid)[..17]);

		// BER that DER does not allow.
		yield return static () => ("a long length of the Name", [0x30, 0x81, 0x14, .. Name(RelativeOid).AsSpan(2)]);
		yield return static () => ("a long length of the value", Name([0x0D, 0x81, 0x04, .. Id]));
		yield return static () => ("an indefinite length of the Name", [0x30, 0x80, .. Name(RelativeOid).AsSpan(2), 0x00, 0x00]);
	}

	[Test]
	[MethodDataSource(nameof(OtherNames))]
	public async Task OtherNamesAreNoId(string @case, byte[] name)
	{
		using (Assert.Multiple())
		{
			await Assert.That(TrustAnchorId.TryDecodeName(name, out TrustAnchorId? id)).IsFalse().Because(@case);
			await Assert.That(id).IsNull().Because(@case);
		}
	}

	[Test]
	public async Task EqualsTheSameIdOnly()
	{
		byte[] source = Convert.FromHexString("81fd5901");
		TrustAnchorId id = TrustAnchorId.Decode(source);
		TrustAnchorId same = TrustAnchorId.Parse("32473.1");
		source[^1] = 0x02;

		using (Assert.Multiple())
		{
			await Assert.That(id.Equals(same)).IsTrue();
			await Assert.That(id.Equals((object)same)).IsTrue();
			await Assert.That(id == same).IsTrue();
			await Assert.That(id.GetHashCode()).IsEqualTo(same.GetHashCode());
			await Assert.That(id.Equals(TrustAnchorId.Parse("32473.2"))).IsFalse();
			await Assert.That(id == TrustAnchorId.Parse("32473.2")).IsFalse();
			await Assert.That(id.Equals(TrustAnchorId.Parse("32472.1"))).IsFalse();
			await Assert.That(id.Equals(TrustAnchorId.Parse("32473"))).IsFalse();
			await Assert.That(id.Equals("32473.1")).IsFalse();
			await Assert.That(id.Equals(null)).IsFalse();
		}
	}

	// draft-ietf-plants-merkle-tree-certs-09, Sec. 6.2, for byte strings of 1 to 255 bytes, whether or not they are IDs.
	[Test]
	public async Task ComparesTheLengthBeforeTheBytes()
	{
		byte[][] ascending = [[0x00], [0x7F], [0x80], [0xFF], [0x00, 0x00], [0x00, 0xFF], [0x01, 0x00], [0xFF, 0x00], new byte[254], new byte[255], Enumerable.Repeat((byte)0xFF, 255).ToArray()];

		using (Assert.Multiple())
		{
			for (int i = 0; i < ascending.Length; ++i)
			{
				for (int j = 0; j < ascending.Length; ++j)
				{
					await Assert.That(Math.Sign(TrustAnchorId.Compare(ascending[i], ascending[j]))).IsEqualTo(i.CompareTo(j)).Because($"{i} and {j}");
				}
			}
		}
	}

	// The IDs that draft-ietf-plants-merkle-tree-certs-09, Secs. 5.2, 8.2 and 8.2.1, derives from that of a certification authority.
	[Test]
	[Arguments("32473.100", new ulong[] { 0, 8 }, "32473.100.0.8")]
	[Arguments("32473.100", new ulong[] { 1, 8, 42 }, "32473.100.1.8.42")]
	[Arguments("32473.100", new ulong[] { 2, 8, 42 }, "32473.100.2.8.42")]
	[Arguments("32473.100", new ulong[] { ulong.MaxValue }, "32473.100.18446744073709551615")]
	[Arguments("32473.100", new ulong[0], "32473.100")]
	public async Task AppendsComponents(string id, ulong[] components, string expected)
	{
		await Assert.That(TrustAnchorId.Parse(id).Append(components)?.ToString()).IsEqualTo(expected);
	}

	[Test]
	public async Task AppendsUpTo32Bytes()
	{
		TrustAnchorId id = TrustAnchorId.Decode(Enumerable.Repeat((byte)0x01, 30).ToArray());

		using (Assert.Multiple())
		{
			await Assert.That(id.Append(0, 1)?.Encoded.Length).IsEqualTo(32);
			await Assert.That(id.Append(128)?.Encoded.Length).IsEqualTo(32);
			await Assert.That(id.Append(0, 1, 1)).IsNull();
			await Assert.That(id.Append(0, 128)).IsNull();
			await Assert.That(id.Append(16384)).IsNull();
		}
	}

	[Test]
	[Arguments("32473.1", "32473.1", true)]
	[Arguments("32473.1.0.8", "32473.1", true)]
	[Arguments("32473", "32473.1", false)]
	[Arguments("32473.10", "32473.1", false)]
	[Arguments("32473.129", "32473.1", false)]
	[Arguments("32473.2.1", "32473.1", false)]
	[Arguments("1.32473.1", "32473.1", false)]
	public async Task IsWithinAnArcByWholeComponents(string id, string arc, bool expected)
	{
		await Assert.That(TrustAnchorId.Parse(id).IsWithin(TrustAnchorId.Parse(arc))).IsEqualTo(expected);
	}

	// Every string of up to maxLength of the characters.
	internal static IEnumerable<string> AllStrings(string characters, int maxLength)
	{
		IEnumerable<string> strings = [""];

		for (int length = 0; length <= maxLength; ++length)
		{
			foreach (string value in strings)
			{
				yield return value;
			}

			strings = strings.SelectMany(value => characters.Select(c => value + c));
		}
	}

	// Sec. 4 of the draft: a relative object identifier in dotted decimal notation.
	[GeneratedRegex(@"^(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*))*\z")]
	private static partial Regex Text { get; }

	private static byte[] Id => [0x81, 0xFD, 0x59, 0x01];

	private static byte[] RelativeOid => Tlv(0x0D, Id);

	private static byte[] Attribute => Sequence(Oid(AttributeOid), RelativeOid);

	private static byte[] Name(params byte[][] value)
	{
		return Sequence(Tlv(0x31, Sequence([Oid(AttributeOid), .. value])));
	}
}
