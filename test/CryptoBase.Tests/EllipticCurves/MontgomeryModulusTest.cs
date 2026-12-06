using CryptoBase.EllipticCurves;
using System.Numerics;
using static CryptoBase.Tests.EllipticCurves.ECTestUtils;
using static CryptoBase.Tests.TestUtils;

namespace CryptoBase.Tests.EllipticCurves;

public class MontgomeryModulusTest
{
	[Test]
	public async Task EveryModulusIsListed()
	{
		await Assert.That(ModulusCase.All().Select(static modulus => modulus.ModulusType)).IsEquivalentTo(ImplementationsOf(typeof(IMontgomeryModulus)));
	}

	// The prime-order curves come from Wycheproof and SM2 from GB/T 32918.5, as CurveCase gives them; Curve25519, Curve448 and SM9 are not among them.
	// Those of Curve25519 and Curve448 are from RFC 7748 and RFC 8032 as their references hold them, and SM9 takes p and N from t = 0x600000000058F98A (GM/T 0044.5, Sec. 3.1).
	[Test]
	[MethodDataSource(typeof(ModulusCase), nameof(ModulusCase.All))]
	public async Task ModulusIsTheCurveConstant(ModulusCase modulus)
	{
		BigInteger expected = (modulus.Curve, modulus.IsOrder) switch
		{
			("curve25519", false) => Curve25519.Curve25519Reference.P,
			("curve25519", true) => Curve25519.Curve25519Reference.L,
			("curve448", false) => Curve448.Curve448Reference.P,
			("curve448", true) => Curve448.Curve448Reference.L,
			("sm9", false) => SM9.SM9Reference.P,
			("sm9", true) => SM9.SM9Reference.N,
			(_, false) => ModulusCase.Decode(CurveCase.ParametersOf(modulus.Curve).P),
			(_, true) => ModulusCase.Decode(CurveCase.ParametersOf(modulus.Curve).N)
		};

		await Assert.That(modulus.Modulus).IsEqualTo(expected);
	}

	// FieldElement relies on the limb count, the encoding length and the storage following from the bit length.
	[Test]
	[MethodDataSource(typeof(ModulusCase), nameof(ModulusCase.All))]
	public async Task SizesFollowTheBitLength(ModulusCase modulus)
	{
		BigInteger m = modulus.Modulus;

		using (Assert.Multiple())
		{
			await Assert.That(modulus.BitLength).IsEqualTo((int)m.GetBitLength());
			await Assert.That(modulus.LimbCount).IsEqualTo((modulus.BitLength + 63) / 64);
			await Assert.That(modulus.ByteLength).IsEqualTo((modulus.BitLength + 7) / 8);
			await Assert.That(modulus.ModulusLimbs.Length).IsEqualTo(modulus.LimbCount);
			await Assert.That(modulus.MontgomeryOneLimbs.Length).IsEqualTo(modulus.LimbCount);
			await Assert.That(modulus.RSquaredLimbs.Length).IsEqualTo(modulus.LimbCount);
			await Assert.That(modulus.StorageSize).IsEqualTo(modulus.LimbCount * sizeof(ulong));
			await Assert.That(modulus.ElementSize).IsEqualTo(modulus.LimbCount * sizeof(ulong));
		}
	}

	[Test]
	[MethodDataSource(typeof(ModulusCase), nameof(ModulusCase.All))]
	public async Task MontgomeryConstantsMatchTheModulus(ModulusCase modulus)
	{
		BigInteger m = modulus.Modulus;
		BigInteger word = BigInteger.One << 64;
		// The odd residues modulo 2^64 form a group of order 2^63.
		BigInteger inverse = BigInteger.ModPow(m, (BigInteger.One << 63) - 1, word);

		using (Assert.Multiple())
		{
			await Assert.That(m * inverse % word).IsEqualTo(BigInteger.One);
			await Assert.That((BigInteger)modulus.NegativeInverse).IsEqualTo(word - inverse);
			await Assert.That(ModulusCase.FromLimbs(modulus.MontgomeryOneLimbs)).IsEqualTo(modulus.R % m);
			await Assert.That(ModulusCase.FromLimbs(modulus.RSquaredLimbs)).IsEqualTo(modulus.R * modulus.R % m);
		}
	}

	// Reduce may give any value below 2m congruent to t·R⁻¹ modulo m, for any t below m·R.
	// The generic reduction takes u·R − Q·m to u for any Q below R, so u next to m and 2m reach the extremes of its final subtraction.
	// Patterned limbs make long carry and borrow chains.
	[Test]
	[MethodDataSource(typeof(ModulusCase), nameof(ModulusCase.All))]
	public async Task ReduceGivesTRInverseBelowTwiceTheModulus(ModulusCase modulus)
	{
		BigInteger m = modulus.Modulus;
		BigInteger r = modulus.R;
		BigInteger limit = m * r;
		BigInteger rInverse = BigInteger.ModPow(r, m - 2, m);
		Random random = new(1);
		SortedSet<BigInteger> products = [0, 1, r - 1, r, (m - 1) * (m - 1), (m - 1) * (r - 1), limit - m, limit - 1];
		BigInteger quotient = ECReference.RandomBelow(random, r);

		foreach (BigInteger u in (BigInteger[])[0, 1, m - 1, m, m + 1, 2 * m - 2, 2 * m - 1])
		{
			// The least Q that keeps u·R − Q·m below m·R.
			BigInteger least = u < m ? 0 : (u - m) * r / m + 1;
			products.UnionWith([u * r, u * r - m, u * r - least * m, u * r - (least + 1) * m, u * r - quotient * m, u * r - (r - 2) * m, u * r - (r - 1) * m]);
		}

		// t = h·R + l with h at 0 or next to m, and l next to 2^BitLength or R: the upper half at its ends and the lower at the length of m and of R.
		BigInteger power = BigInteger.One << modulus.BitLength;

		foreach (BigInteger high in (BigInteger[])[0, 1, m - 2, m - 1])
		{
			foreach (BigInteger low in (BigInteger[])[0, 1, power - 1, power, r - r / power, r - power, r - power + 1, r - 1])
			{
				products.Add(high * r + low);
			}
		}

		// For P-384, whose −m⁻¹ mod 2^64 is 2^32 + 1, a limb 0 of 2^64 − 2^33 + 1 gives the first round q = 2^64 − 2^32 + 1, at the bottom of the range and next to its top.
		products.UnionWith([0xFFFFFFFE00000001, limit - r + 0xFFFFFFFE00000001]);

		for (int i = 0; i < 256; ++i)
		{
			products.Add(ECReference.RandomBelow(random, limit));
			products.Add(PatternedBelow(random, limit));
		}

		products.RemoveWhere(product => product < 0 || product >= limit);
		List<string> failures = [];

		foreach (BigInteger product in products)
		{
			BigInteger reduced = modulus.Reduce(product);

			if (reduced >= 2 * m || reduced % m != product * rInverse % m)
			{
				failures.Add($"{product:X} gave {reduced:X}");
			}
		}

		await Assert.That(failures).IsEmpty();
	}
}
