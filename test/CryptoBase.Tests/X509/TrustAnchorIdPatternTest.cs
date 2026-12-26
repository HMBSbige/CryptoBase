using CryptoBase.X509;
using System.Numerics;
using System.Text.RegularExpressions;

namespace CryptoBase.Tests.X509;

public partial class TrustAnchorIdPatternTest
{
	// The patterns of draft-ietf-tls-trust-anchor-ids-08, App. B, 32473.{123-456}.{789-} and 32473.{2^64+1 - 2^64+3}.
	private const string Example = "81fd5981fd597b8348861580";
	private const string Beyond64Bits = "81fd5981fd598280808080808080800182808080808080808003";

	// The vectors of App. B, whose IDs TrustAnchorIdTest has with their texts.
	[Test]
	[Arguments(Example, "81fd597b8615", true)]
	[Arguments(Example, "81fd59822c8704", true)]
	[Arguments(Example, "81fd598348868d1f", true)]
	[Arguments(Example, "81fd59834881ffffffffffffffff7f", true)]
	[Arguments(Example, "81fd59834882808080808080808000", true)]
	[Arguments(Example, "81fd597b", false)]
	[Arguments(Example, "81fd597b861500", false)]
	[Arguments(Example, "81fd5a7b8615", false)]
	[Arguments(Example, "81fd5983748615", false)]
	[Arguments(Example, "81fd597b853c", false)]
	[Arguments(Beyond64Bits, "81fd5982808080808080808001", true)]
	[Arguments(Beyond64Bits, "81fd5982808080808080808002", true)]
	[Arguments(Beyond64Bits, "81fd5982808080808080808003", true)]
	[Arguments(Beyond64Bits, "81fd5902", false)]
	[Arguments(Beyond64Bits, "81fd5982808080808080808000", false)]
	[Arguments(Beyond64Bits, "81fd5982808080808080808004", false)]
	public async Task ContainsTheIdsOfTheVectors(string pattern, string id, bool expected)
	{
		await Assert.That(TrustAnchorIdPattern.Decode(Convert.FromHexString(pattern)).Contains(TrustAnchorId.Decode(Convert.FromHexString(id)))).IsEqualTo(expected);
	}

	[Test]
	[Arguments("32473.{123-456}", "32473.122", false)]
	[Arguments("32473.{123-456}", "32473.123", true)]
	[Arguments("32473.{123-456}", "32473.456", true)]
	[Arguments("32473.{123-456}", "32473.457", false)]
	[Arguments("32473.{0-}", "32473.0", true)]
	[Arguments("{0-}", "26959946667150639794667015087019630673637144422540572481103610249215", true)]
	[Arguments("{26959946667150639794667015087019630673637144422540572481103610249214-}", "26959946667150639794667015087019630673637144422540572481103610249213", false)]

	// The bounds are compared as numbers, of which 128 is 8100 and 255 is 817F.
	[Arguments("{127-129}", "128", true)]
	[Arguments("{128-255}", "127", false)]

	// A range whose bounds are the wrong way round is valid and has nothing in it.
	[Arguments("32473.{456-123}", "32473.123", false)]
	[Arguments("32473.{456-123}", "32473.300", false)]
	[Arguments("32473.{456-123}", "32473.456", false)]

	// So is the pattern without a component, as no ID is empty.
	[Arguments("", "0", false)]
	public async Task ContainsTheIdsWithinItsBounds(string pattern, string id, bool expected)
	{
		await Assert.That(TrustAnchorIdPattern.Parse(pattern).Contains(TrustAnchorId.Parse(id))).IsEqualTo(expected);
	}

	public static IEnumerable<Func<(string Hex, string Text)>> Patterns()
	{
		yield return static () => (Example, "32473.{123-456}.{789-}");
		yield return static () => (Beyond64Bits, "32473.{18446744073709551617-18446744073709551619}");

		// The CertificatePropertyList of draft-ietf-tls-trust-anchor-ids-08, Sec. 7.3.
		yield return static () => ("910b910b0202648148", "2187.2.{100-200}");
		yield return static () => ("81fd5981fd5903032a80648148", "32473.3.{42-}.{100-200}");

		// The patterns of draft-ietf-plants-merkle-tree-certs-09, Sec. 8.2.1.
		yield return static () => ("81fd5981fd596464020200800080", "32473.100.2.{0-}.{0-}");
		yield return static () => ("81fd5981fd596464020208082a80", "32473.100.2.8.{42-}");

		yield return static () => ("", "");
		yield return static () => ("0503", "{5-3}");
		yield return static () => ("0000", "0");

		// 255 bytes: of the most ranges, and of one range from 2^1778-1, the greatest bound that there is.
		yield return static () => (string.Concat(Enumerable.Repeat("7f7e", 126)) + "7f8100", string.Concat(Enumerable.Repeat("{127-126}.", 126)) + "{127-128}");
		yield return static () => (string.Concat(Enumerable.Repeat("ff", 253)) + "7f80", $"{{{BigInteger.Pow(2, 1778) - 1}-}}");
	}

	[Test]
	[MethodDataSource(nameof(Patterns))]
	public async Task HasABinaryRepresentationAndAText(string hex, string text)
	{
		TrustAnchorIdPattern decoded = TrustAnchorIdPattern.Decode(Convert.FromHexString(hex));
		TrustAnchorIdPattern parsed = TrustAnchorIdPattern.Parse(text);

		using (Assert.Multiple())
		{
			await Assert.That(Convert.ToHexStringLower(decoded.Encoded.Span)).IsEqualTo(hex);
			await Assert.That(decoded.ToString()).IsEqualTo(text);
			await Assert.That(Convert.ToHexStringLower(parsed.Encoded.Span)).IsEqualTo(hex);
			await Assert.That(parsed).IsEqualTo(decoded);
		}
	}

	public static IEnumerable<Func<(string Case, string Hex)>> InvalidEncodings()
	{
		// App. B.1.
		yield return static () => ("an odd number of bounds", "81fd59");
		yield return static () => ("a truncated lower bound", "81fd");
		yield return static () => ("a truncated upper bound", "81fd5981ffff");
		yield return static () => ("an infinite lower bound", "8042");

		yield return static () => ("an infinite lower bound of the second component", "00808000");
		yield return static () => ("an infinite upper bound and one more", "008001");
		yield return static () => ("a lower bound with a leading zero", "800100");
		yield return static () => ("256 bytes", string.Concat(Enumerable.Repeat("0080", 128)));
	}

	[Test]
	[MethodDataSource(nameof(InvalidEncodings))]
	public async Task DecodeRefusesWhatIsNoPattern(string @case, string hex)
	{
		await Assert.That(() => TrustAnchorIdPattern.Decode(Convert.FromHexString(hex))).ThrowsExactly<ArgumentException>().WithParameterName("source").Because(@case);
	}

	public static IEnumerable<Func<string>> InvalidTexts()
	{
		yield return static () => " 32473.{1-2}";
		yield return static () => "{1 - 2}";
		yield return static () => "{1-2}\n";
		yield return static () => "{+1-2}";
		yield return static () => "{1-+2}";
		yield return static () => "{1\u20132}";
		yield return static () => "{1-\u0663}";
		yield return static () => "{1-\u221E}";
		yield return static () => "{1-2.3-4}";

		// 256 bytes: with a number, an upper bound, and infinity as the one that does not fit.
		yield return static () => string.Concat(Enumerable.Repeat("0.", 127)) + "0";
		yield return static () => string.Concat(Enumerable.Repeat("0.", 126)) + "{128-129}";
		yield return static () => string.Concat(Enumerable.Repeat("0.", 126)) + "{16384-}";

		// 2^1785, the first bound of 256 bytes.
		yield return static () => $"{{{BigInteger.Pow(2, 1785)}-}}";
	}

	[Test]
	[MethodDataSource(nameof(InvalidTexts))]
	public async Task ParseRefusesWhatIsNoPattern(string text)
	{
		using (Assert.Multiple())
		{
			await Assert.That(TrustAnchorIdPattern.TryParse(text, out TrustAnchorIdPattern? pattern)).IsFalse();
			await Assert.That(pattern).IsNull();
			await Assert.That(() => TrustAnchorIdPattern.Parse(text)).ThrowsExactly<FormatException>();
		}
	}

	// The grammar of the text, against every string of up to six of the characters that matter to it.
	[Test]
	public async Task ParsesExactlyTheCanonicalText()
	{
		List<string> differences = [];

		foreach (string text in TrustAnchorIdTest.AllStrings("01.{-}", 6))
		{
			bool parsed = TrustAnchorIdPattern.TryParse(text, out TrustAnchorIdPattern? pattern);

			if (parsed != Text.IsMatch(text) || parsed && pattern?.ToString() != text)
			{
				differences.Add(text);
			}
		}

		await Assert.That(differences).IsEmpty();
	}

	// An ID equals the ID of an anchor, or is in a pattern of its groups (draft-ietf-tls-trust-anchor-ids-08, Sec. 5.3); neither is the other, even for a pattern of one ID.
	[Test]
	public async Task APatternOfOneIdIsNotThatId()
	{
		TrustAnchorId id = TrustAnchorId.Parse("32473.1");
		TrustAnchorIdPattern pattern = TrustAnchorIdPattern.Parse("32473.1");

		using (Assert.Multiple())
		{
			await Assert.That(pattern.Contains(id)).IsTrue();
			await Assert.That(pattern.Equals(id)).IsFalse();
			await Assert.That(id.Equals(pattern)).IsFalse();
			await Assert.That(Convert.ToHexStringLower(pattern.Encoded.Span)).IsEqualTo("81fd5981fd590101");
		}
	}

	[Test]
	public async Task EqualsTheSamePatternOnly()
	{
		byte[] source = Convert.FromHexString("81fd5981fd590003");
		TrustAnchorIdPattern pattern = TrustAnchorIdPattern.Decode(source);
		TrustAnchorIdPattern same = TrustAnchorIdPattern.Parse("32473.{0-3}");
		source[^1] = 0x02;

		using (Assert.Multiple())
		{
			await Assert.That(pattern.Equals(same)).IsTrue();
			await Assert.That(pattern.Equals((object)same)).IsTrue();
			await Assert.That(pattern == same).IsTrue();
			await Assert.That(pattern.GetHashCode()).IsEqualTo(same.GetHashCode());
			await Assert.That(pattern.Equals(TrustAnchorIdPattern.Parse("32473.{0-2}"))).IsFalse();
			await Assert.That(pattern == TrustAnchorIdPattern.Parse("32473.{0-2}")).IsFalse();
			await Assert.That(pattern.Equals(TrustAnchorIdPattern.Parse("32473.{0-}"))).IsFalse();
			await Assert.That(() => pattern.Contains(null!)).ThrowsExactly<ArgumentNullException>().WithParameterName("id");
			await Assert.That(pattern.Equals(null)).IsFalse();
		}
	}

	// Sec. 5.3.1: for each pair, one number if the bounds are equal, and otherwise {min-max} or {min-}.
	[GeneratedRegex(@"^((0|[1-9][0-9]*|\{(?<min>0|[1-9][0-9]*)-(?!\k<min>\})(0|[1-9][0-9]*)?\})(\.(?!\z)|\z))*\z")]
	private static partial Regex Text { get; }
}
