using CryptoBase.EllipticCurves;

namespace CryptoBase.Tests.EllipticCurves;

[InheritsTests]
internal sealed class P256Field52Test() : Field52Test<P256Curve, P256Field52, P256Order>(8);
