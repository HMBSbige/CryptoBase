namespace CryptoBase.Kems.MLKem;

internal readonly struct MLKem1024Parameters : IMLKemParameters
{
	public static int K => 4;

	public static int Eta1 => 2;

	public static int Du => 11;

	public static int Dv => 5;

	// id-alg-ml-kem-1024, 2.16.840.1.101.3.4.4.3.
	public static ReadOnlySpan<byte> AlgorithmIdentifier => [0x30, 0x0B, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x03];
}
