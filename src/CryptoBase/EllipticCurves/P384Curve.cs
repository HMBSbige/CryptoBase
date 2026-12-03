namespace CryptoBase.EllipticCurves;

internal readonly struct P384Curve : IECCurve
{
	public static ReadOnlySpan<byte> AlgorithmIdentifier =>
	[
		0x30, 0x10, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22,
	];

	public static ReadOnlySpan<ulong> B =>
	[
		0x2A85C8EDD3EC2AEFUL, 0xC656398D8A2ED19DUL, 0x0314088F5013875AUL, 0x181D9C6EFE814112UL,
		0x988E056BE3F82D19UL, 0xB3312FA7E23EE7E4UL,
	];

	public static ReadOnlySpan<ulong> GeneratorX =>
	[
		0x3A545E3872760AB7UL, 0x5502F25DBF55296CUL, 0x59F741E082542A38UL, 0x6E1D3B628BA79B98UL,
		0x8EB1C71EF320AD74UL, 0xAA87CA22BE8B0537UL,
	];

	public static ReadOnlySpan<ulong> GeneratorY =>
	[
		0x7A431D7C90EA0E5FUL, 0x0A60B1CE1D7E819DUL, 0xE9DA3113B5F0B8C0UL, 0xF8F41DBD289A147CUL,
		0x5D9E98BF9292DC29UL, 0x3617DE4A96262C6FUL,
	];

	public static int GeneratorWindowWidth => 7;
}
