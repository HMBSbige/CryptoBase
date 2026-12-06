using CryptoBase.EllipticCurves;
using System.Numerics;

namespace CryptoBase.Tests.EllipticCurves;

[InheritsTests]
internal sealed class SM2Field52Test() : Field52Test<SM2Curve, SM2Field52, SM2Order>(10)
{
	// TrySquareRoot must accept a value just if it is a square, as BigInteger.ModPow decides it, and give a root in the form whose Montgomery square is the value.
	// The values are v² and −v² for each residue v, in every representation of the form; −v² is not a square unless 0, as −1 is not a square for p ≡ 3 (mod 4).
	[Test]
	public async Task TrySquareRootFindsTheRootsOfSquares()
	{
		Random random = new(4);
		SortedSet<BigInteger> roots = [0, 1, 2, 3, P - 1, P - 2, (P - 1) / 2];
		AddLimbBoundaries(roots);

		for (int i = 0; i < RandomCount; ++i)
		{
			roots.Add(RandomBelow(random, P));
		}

		List<string> failures = [];

		foreach (BigInteger root in roots)
		{
			BigInteger square = Mod(root * root);

			foreach (BigInteger value in (BigInteger[])[square, Mod(-square)])
			{
				bool expected = BigInteger.ModPow(value, (P - 1) / 2, P) <= 1;

				foreach (SM2Field52 element in Representations(value, random))
				{
					bool found = SM2Field52.TrySquareRoot(in element, out SM2Field52 result);
					BigInteger r = ValueOf(result);

					if (found != expected || found && (Mod(r * r * RInverse) != value || !IsInForm(result)))
					{
						failures.Add($"TrySquareRoot {ShowLimbs(element)} gave {found} and {ShowLimbs(result)}");
					}
				}
			}
		}

		await Assert.That(failures).IsEmpty();
	}
}
