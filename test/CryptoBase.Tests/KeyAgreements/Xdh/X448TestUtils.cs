using System.Numerics;
using static CryptoBase.Tests.EllipticCurves.Curve448.Curve448Reference;

namespace CryptoBase.Tests.KeyAgreements.Xdh;

internal static class X448TestUtils
{
	// Order dividing 4: 0, 1 and p − 1, with 0 and 1 also as p and p + 1; 2p − 1 does not fit.
	public static byte[][] SmallOrderPublicKeys()
	{
		BigInteger[] values = [0, 1, P - 1, P, P + 1];
		return [.. values.Select(static u => EncodeInteger(u))];
	}

	// Two of the eight private keys that clamp to 4L, whose public key is 0: 4L, which has bit 447 set, and the key with bit 447 clear and the two low bits set.
	public static byte[][] ClampedMultiplesOfTheOrder()
	{
		return [EncodeInteger(4 * L), EncodeInteger(4 * L - (BigInteger.One << 447) + 3)];
	}
}
