using CryptoBase.Rsa.Arithmetic;
using System.Numerics;
using static CryptoBase.Tests.Rsa.Arithmetic.RsaArithmeticTestUtils;

namespace CryptoBase.Tests.Rsa.Arithmetic;

public class MontgomeryKernelDispatchTest
{
	// The dispatch takes a vector kernel where the platform has one whose windows hold the digits, with the smallest window that does.
	// Otherwise it takes the largest digits that fit in the platform's family of kernels, so that a modulus of any size up to 16384 bits gets a kernel.
	// With AVX-512, the windows of eight vectors or more keep the operands in staging.
	// With AVX2, MontgomeryKernelAvx2 takes every modulus that AVX-512 does not, with every vector of four digits past vector 0 in its window as far as MaxAvx2WindowVectors.
	// On ARM64 the family is MontgomeryKernel64ColumnPairs for the shorter moduli and MontgomeryKernelAdvSimd for the longer ones.
	[Test]
	public async Task DispatchTakesTheBestKernelThatFits()
	{
		List<string> failures = [];
		MontgomeryKernelCase[] kernels = [.. MontgomeryKernelCase.All().Where(static kernel => kernel.IsSupported)];
		bool arm64 = MontgomeryKernelAdvSimd<Radix28>.IsSupported;
		Type platformFamily = MontgomeryKernel64<Radix57>.IsSupported ? typeof(MontgomeryKernel64<>) : typeof(MontgomeryKernel32<>);
		bool advSimd = false;

		foreach (int limbs in Enumerable.Range(1, 256))
		{
			ulong[] modulus = ToLimbs((BigInteger.One << 64 * limbs) - 1, limbs);
			using MontgomeryContext context = MontgomeryKernelDispatch.Create(modulus);
			Type kernelType = context.GetType().GetGenericArguments()[0];
			MontgomeryKernelCase chosen = kernels.Single(kernel => kernel.KernelType == kernelType);
			Type family = chosen.KernelType.GetGenericTypeDefinition();
			MontgomeryKernelCase[] fitting = [.. kernels.Where(kernel => kernel.KernelType.GetGenericTypeDefinition() == family && kernel.Fits(limbs))];
			bool vector = MontgomeryKernelCase.IsVector(chosen.KernelType);
			bool expectedFamily;

			if (arm64)
			{
				// Once the AdvSimd kernel is chosen, every longer modulus keeps it.
				expectedFamily = family == typeof(MontgomeryKernelAdvSimd<>) || family == typeof(MontgomeryKernel64ColumnPairs<>) && !advSimd;
				advSimd |= family == typeof(MontgomeryKernelAdvSimd<>);
			}
			else
			{
				int avx512Vectors = (MontgomeryContext<MontgomeryKernelAvx512<Avx512Window>>.GetDigitCount(limbs) + 7) / 8;
				bool avx512 = MontgomeryKernelAvx512<Avx512Window>.IsSupported && avx512Vectors <= MontgomeryKernelDispatch.MaxAvx512Vectors;
				Type avx512Family = avx512Vectors < MontgomeryKernelDispatch.MinAvx512StagedVectors ? typeof(MontgomeryKernelAvx512<>) : typeof(MontgomeryKernelAvx512Staged<>);
				Type expected = avx512 ? avx512Family : MontgomeryKernelAvx2<Avx2Window>.IsSupported ? typeof(MontgomeryKernelAvx2<>) : platformFamily;
				expectedFamily = family == expected;
			}

			int vectors = Math.Max((context.DigitCount + 3) / 4, 2);
			bool better = family == typeof(MontgomeryKernelAvx2<>) ? chosen.WindowVectors != Math.Min(vectors - 1, MontgomeryKernelDispatch.MaxAvx2WindowVectors) : vector ? fitting.Any(kernel => kernel.MaxDigitCount < chosen.MaxDigitCount) : fitting.Any(kernel => kernel.DigitBits > chosen.DigitBits);

			if (!chosen.Fits(limbs) || !expectedFamily || better)
			{
				failures.Add($"{limbs} limbs: {chosen}");
			}
		}

		await Assert.That(failures).IsEmpty();
	}

	// A pair where the platform has a pair kernel that holds the digits of both moduli, of one limb count, within the window or limb bounds that MontgomeryKernelDispatch sets for pairs;
	// the smallest such window, or with AVX2 alone the window of every vector past vector 0 as far as MaxAvx2WindowVectors.
	// The contexts of the moduli have the digits of the pair kernel, or are those of Create without a pair.
	[Test]
	public async Task DispatchPairsWhereItIsFaster()
	{
		List<string> failures = [];
		MontgomeryPairKernelCase[] kernels = [.. MontgomeryPairKernelCase.All().Where(static kernel => kernel.IsSupported)];
		bool avx2 = !MontgomeryKernelAvx512<Avx512Window>.IsSupported && MontgomeryPairKernelAvx2<Avx2PairWindow>.IsSupported;

		for (int limbs = 1; limbs <= 64; ++limbs)
		{
			ulong[] p = ToLimbs((BigInteger.One << 64 * limbs) - 1, limbs);
			ulong[] q = ToLimbs((BigInteger.One << 64 * limbs - 1) + 1, limbs);
			ulong[] longer = ToLimbs((BigInteger.One << 64 * limbs + 63) + 1, limbs + 1);
			using MontgomeryContext single = MontgomeryKernelDispatch.Create(p);
			using MontgomeryContext longerSingle = MontgomeryKernelDispatch.Create(longer);
			int vectors = (single.DigitCount + 3) / 4;
			bool expected = MontgomeryPairKernelAvx512<Avx512PairWindow>.IsSupported && vectors is >= MontgomeryKernelDispatch.MinAvx512PairVectors and <= MontgomeryKernelDispatch.MaxAvx512PairVectors || MontgomeryPairKernelAdvSimd<Radix28>.IsSupported && limbs is >= MontgomeryKernelDispatch.MinAdvSimdPairLimbs and <= MontgomeryKernelDispatch.MaxAdvSimdPairLimbs || avx2 && single.DigitCount >= MontgomeryPairKernelAvx2<Avx2PairWindow>.MinDigitCount;

			using (MontgomeryPairContext? pair = MontgomeryKernelDispatch.CreatePair(p, q, out MontgomeryContext first, out MontgomeryContext second))
			using (first)
			using (second)
			{
				MontgomeryPairKernelCase? chosen = pair is null ? null : kernels.Single(kernel => kernel.KernelType == pair.GetType().GetGenericArguments()[0]);
				bool otherWindow = chosen is not null && (chosen.KernelType.GetGenericTypeDefinition() == typeof(MontgomeryPairKernelAvx2<>) ? chosen.WindowVectors != Math.Min(Math.Max((first.DigitCount + 1) / 2, 2) - 1, MontgomeryKernelDispatch.MaxAvx2WindowVectors) : kernels.Any(kernel => kernel.MaxDigitCount >= first.DigitCount && kernel.MaxDigitCount < chosen.MaxDigitCount));

				if (pair is null == expected || chosen is not null && (chosen.MaxDigitCount < first.DigitCount || otherWindow))
				{
					failures.Add($"{limbs} limbs: {chosen?.ToString() ?? "no pair"}");
				}

				using MontgomeryContext expectedSingle = chosen?.CreateSingle(p) ?? MontgomeryKernelDispatch.Create(p);

				if (first.GetType() != expectedSingle.GetType() || second.GetType() != expectedSingle.GetType())
				{
					failures.Add($"{limbs} limbs: {first.GetType().Name} and {second.GetType().Name} with {chosen?.ToString() ?? "no pair"}");
				}
			}

			using (MontgomeryPairContext? unequal = MontgomeryKernelDispatch.CreatePair(p, longer, out MontgomeryContext first, out MontgomeryContext second))
			using (first)
			using (second)
			{
				if (unequal is not null || first.GetType() != single.GetType() || second.GetType() != longerSingle.GetType())
				{
					failures.Add($"{limbs} and {limbs + 1} limbs: {unequal?.GetType().Name ?? "no pair"} with {first.GetType().Name} and {second.GetType().Name}");
				}
			}
		}

		await Assert.That(failures).IsEmpty();
	}

	// Limb counts around powers of two up to MaxExponentiationLimbs.
	[Test]
	[MatrixDataSource]
	public async Task ExponentiateThroughTheDispatchMatchesReference([Matrix(1, 2, 3, 5, 8, 9, 16, 17, 32, 33, 64)] int limbs)
	{
		List<string> failures = [];
		Random random = new(limbs);

		foreach (BigInteger n in ModuliToTest(random, limbs))
		{
			using MontgomeryContext context = MontgomeryKernelDispatch.Create(ToLimbs(n, limbs));
			ExponentiateEveryWay(failures, MontgomeryKernelCase.Of(context), context, n, random);
		}

		await Assert.That(failures).IsEmpty();
	}
}
