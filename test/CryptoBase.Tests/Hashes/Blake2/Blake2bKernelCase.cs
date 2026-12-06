using CryptoBase.Hashes.Blake2;

namespace CryptoBase.Tests.Hashes.Blake2;

public abstract class Blake2bKernelCase : IKernelCase
{
	public static IEnumerable<Blake2bKernelCase> All()
	{
		yield return new Kernel<Blake2bScalar>();
		yield return new Kernel<Blake2bVector128>();
		yield return new Kernel<Blake2bVector256>();
	}

	public abstract Type KernelType { get; }

	public abstract bool IsSupported { get; }

	public abstract void Compress(ulong[] state, ReadOnlySpan<byte> blocks, UInt128 counter, ulong finalFlag);

	public override string ToString()
	{
		return KernelType.Name;
	}

	private sealed class Kernel<TKernel> : Blake2bKernelCase where TKernel : IBlake2bKernel
	{
		public override Type KernelType => typeof(TKernel);

		public override bool IsSupported => TKernel.IsSupported;

		public override void Compress(ulong[] state, ReadOnlySpan<byte> blocks, UInt128 counter, ulong finalFlag)
		{
			TKernel.Compress(ref state[0], blocks, counter, finalFlag);
		}
	}
}
