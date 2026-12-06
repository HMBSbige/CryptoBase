using CryptoBase.Ciphers.Blocks.SM4;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;

namespace CryptoBase.Tests.Ciphers.Blocks.SM4;

public abstract class SM4KernelCase : IKernelCase
{
	public static IEnumerable<SM4KernelCase> All()
	{
		yield return new Kernel<SM4AesNI>();
		yield return new Kernel<SM4Gfni>();
		yield return new Kernel<SM4Neon>();
#if NET11_0_OR_GREATER
		yield return new Kernel<SM4Arm>();
#endif
	}

	// The vector S-boxes of the kernels; SM4Arm has none.
	public static IEnumerable<SboxCase> Sboxes()
	{
		yield return new Sbox<Vector128<byte>>(nameof(SM4AesNI), SM4AesNI.IsSupported, SM4AesNI.Substitute);
		yield return new Sbox<Vector128<byte>>(nameof(SM4Gfni), SM4Gfni.IsSupported, SM4Gfni.Substitute);
		yield return new Sbox<Vector256<byte>>($"{nameof(SM4Gfni)} 256", SM4Gfni.IsSupported && Gfni.V256.IsSupported, SM4Gfni.Substitute);
		yield return new Sbox<Vector512<byte>>($"{nameof(SM4Gfni)} 512", SM4Gfni.IsSupported && Gfni.V512.IsSupported, SM4Gfni.Substitute);
		yield return new Sbox<Vector128<byte>>(nameof(SM4Neon), SM4Neon.IsSupported, SM4Neon.Substitute);
	}

	public abstract Type KernelType { get; }

	public abstract bool IsSupported { get; }

	public abstract int MaxBlocks { get; }

	internal abstract void Process(int width, int count, ref uint rk, ref byte source, ref byte destination);

	public override string ToString()
	{
		return KernelType.Name;
	}

	public abstract class SboxCase(string name, bool isSupported) : IKernelCase
	{
		public bool IsSupported => isSupported;

		// Substitutes each byte of the words, as many words at a time as the vector holds.
		public abstract uint[] Substitute(uint[] words);

		public override string ToString()
		{
			return name;
		}
	}

	private sealed class Sbox<TVector>(string name, bool isSupported, Func<TVector, TVector> substitute) : SboxCase(name, isSupported) where TVector : unmanaged
	{
		public override uint[] Substitute(uint[] words)
		{
			uint[] result = new uint[words.Length];
			ReadOnlySpan<TVector> source = MemoryMarshal.Cast<uint, TVector>(words);
			Span<TVector> destination = MemoryMarshal.Cast<uint, TVector>(result.AsSpan());

			for (int i = 0; i < source.Length; ++i)
			{
				destination[i] = substitute(source[i]);
			}

			return result;
		}
	}

	private sealed class Kernel<TKernel> : SM4KernelCase where TKernel : struct, ISM4Kernel
	{
		public override Type KernelType => typeof(TKernel);

		public override bool IsSupported => TKernel.IsSupported;

		public override int MaxBlocks => TKernel.MaxBlocks;

		internal override void Process(int width, int count, ref uint rk, ref byte source, ref byte destination)
		{
			TKernel.Process(width, count, ref rk, ref source, ref destination);
		}
	}
}
