using CryptoBase.EllipticCurves;
using System.Numerics;

namespace CryptoBase.Tests.EllipticCurves;

// The tests that P256Field52 and SM2Field52 share, with inputs anywhere in the form that their members take, limbs 0 to 3 below 2^53 and limb 4 below 2^50, as well as canonical ones: a value v also stands as v + kp for every k that fits, with limbs as large as the form allows.
// Every result must be in that form, and some in the tighter forms that the formulas rely on.
[InheritsTests]
internal abstract class Field52Test<TCurve, TField, TOrder>(int chainSeed) : ECFieldTest<TCurve, TField, TOrder>(52, 1UL << 53, 1UL << 50, BigInteger.One << 260, 1UL << 48, chainSeed)
	where TCurve : struct, IECCurve
	where TField : unmanaged, IECField<TField>
	where TOrder : unmanaged, IMontgomeryModulus
{
	// The column sums and Montgomery rounds keep within 64 bits for limbs below 2^56, beyond the form.
	// For SM2Field52, limbs of only their low byte, or of all but their low four bits, make the most negative spreads at limb i + 1 and limb i + 4, which may take limbs of the product below 0 before their carries.
	[Test]
	public async Task MultiplyTakesLimbsBelow2To56()
	{
		const ulong most = (1UL << 56) - 1;
		const ulong lowByte = 0xFF;
		const ulong highBits = (1UL << 36) - 16;
		List<TField> values = [Limbs(most, most, most, most, most), Limbs(most, 0, most, 0, most), Limbs(0, most, 0, most, 0), Limbs(Low - 1, Low - 1, Low - 1, Low - 1, most), Limbs(lowByte, 0, 0, 0, 0), Limbs(lowByte, lowByte, lowByte, lowByte, lowByte), Limbs(highBits, highBits, highBits, highBits, highBits), Limbs(1, 0, 0, 0, 0)];
		Random random = new(2);

		for (int i = 0; i < RandomCount; ++i)
		{
			values.Add(Limbs(Next(random, most), Next(random, most), Next(random, most), Next(random, most), Next(random, most)));
			values.Add(Limbs(Next(random, 1UL << 8), Next(random, 1UL << 8), Next(random, 1UL << 8), Next(random, 1UL << 8), Next(random, 1UL << 8)));
		}

		List<string> failures = [];

		foreach (TField x in values)
		{
			BigInteger a = ValueOf(x);

			foreach (TField y in values)
			{
				TField.Multiply(in x, in y, out TField product);

				if (!IsProduct(product, a, ValueOf(y), false))
				{
					failures.Add($"Multiply {ShowLimbs(x)}, {ShowLimbs(y)} gave {ShowLimbs(product)}");
				}
			}

			TField.Square(in x, out TField square);

			if (!IsProduct(square, a, a, false))
			{
				failures.Add($"Square {ShowLimbs(x)} gave {ShowLimbs(square)}");
			}
		}

		await Assert.That(failures).IsEmpty();
	}

	// For limbs below 2^62, limbs 0 to 3 come out below 2^52, limb 4 below 2^48 + 2^16·h + 2^10 for h = L4 >> 48, and the value below 2p.
	// For P256Field52, limbs 1 and 3 at 0 with h at its most take them below 0 before the carries; for SM2Field52, every limb at its most, with h at its most, takes limb 1 and the carries to their largest.
	[Test]
	public async Task WeakReduceTakesLimbsBelow2To62()
	{
		const ulong most = (1UL << 62) - 1;
		List<TField> values = [Limbs(most, most, most, most, most), Limbs(0, 0, 0, 0, most), Limbs(most, 0, most, 0, most), Limbs(0, most, 0, 0, most), Limbs(0, 0, 0, 0, 1UL << 48), Limbs(0, 0, 0, 0, 0), Represent(Largest, AllHigh)!.Value];
		Random random = new(3);

		for (int i = 0; i < 4 * RandomCount; ++i)
		{
			values.Add(Limbs(Next(random, most), Next(random, most), Next(random, most), Next(random, most), Next(random, most)));
			values.Add(Limbs(Next(random, Low), Next(random, Low), Next(random, Low), Next(random, Low), Next(random, most)));
		}

		List<string> failures = [];

		foreach (TField value in values)
		{
			TField.WeakReduce(in value, out TField result);
			ulong h = LimbsOf(value)[4] >> 48;
			BigInteger reduced = ValueOf(result);

			if (Mod(reduced) != Mod(ValueOf(value)) || reduced >= 2 * P || !IsInForm(result, Low, (1UL << 48) + (h << 16) + (1UL << 10)))
			{
				failures.Add($"WeakReduce {ShowLimbs(value)} gave {ShowLimbs(result)}");
			}
		}

		await Assert.That(failures).IsEmpty();
	}

	// Multiply leaves limbs 0 to 3 below 2^52 and the value below x·y/2^260 + p, so limb 4 below 2^49 for inputs of the form.
	private protected override bool IsProduct(in TField actual, BigInteger x, BigInteger y)
	{
		return IsProduct(actual, x, y, true);
	}

	// WeakReduce leaves limbs 0 to 3 below 2^52 and the value below 2p.
	private protected override bool IsReduced(in TField actual, BigInteger expected)
	{
		BigInteger value = ValueOf(actual);
		return Mod(value) == Mod(expected) && value < 2 * P && IsInForm(actual, Low, 1UL << 49);
	}

	private bool IsProduct(in TField actual, BigInteger x, BigInteger y, bool inForm)
	{
		BigInteger value = ValueOf(actual);
		return Mod(value) == Mod(x * y * RInverse) && value * R < x * y + P * R && IsInForm(actual, Low, inForm ? 1UL << 49 : ulong.MaxValue);
	}
}
