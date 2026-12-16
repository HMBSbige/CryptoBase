using CryptoBase.EllipticCurves;
using CryptoBase.EllipticCurves.Curve25519;
using CryptoBase.EllipticCurves.Curve448;
using CryptoBase.EllipticCurves.SM9;
using CryptoBase.Kems.MLKem;
using CryptoBase.Rsa.Arithmetic;
using CryptoBase.Signatures.MLDsa;
using CryptoBase.Tests.EllipticCurves;
using CryptoBase.Tests.EllipticCurves.Curve25519;
using CryptoBase.Tests.EllipticCurves.Curve448;
using CryptoBase.Tests.EllipticCurves.SM9;
using CryptoBase.Tests.Kems.MLKem;
using CryptoBase.Tests.Rsa.Arithmetic;
using CryptoBase.Tests.Signatures.MLDsa;
using static CryptoBase.Tests.TestUtils;

namespace CryptoBase.Tests;

public class KernelCatalogTest
{
	[Test]
	public async Task Curve25519KernelsAreListed()
	{
		await Assert.That(Curve25519KernelCase.All().Select(static kernel => kernel.KernelType)).IsEquivalentTo(ImplementationsOf(typeof(ICurve25519Kernel)));
	}

	[Test]
	public async Task Curve448KernelsAreListed()
	{
		await Assert.That(Curve448KernelCase.All().Select(static kernel => kernel.KernelType)).IsEquivalentTo(ImplementationsOf(typeof(ICurve448Kernel)));
	}

	[Test]
	public async Task SM9KernelsAreListed()
	{
		await Assert.That(SM9KernelCase.All().Select(static kernel => kernel.KernelType is { IsGenericType: true } type ? type.GetGenericTypeDefinition() : kernel.KernelType).Distinct()).IsEquivalentTo(ImplementationsOf(typeof(ISM9Kernel)));
	}

	[Test]
	public async Task MontgomeryKernelsAreListed()
	{
		await Assert.That(MontgomeryKernelCase.All().Select(static kernel => kernel.KernelType.GetGenericTypeDefinition()).Distinct()).IsEquivalentTo(ImplementationsOf(typeof(IMontgomeryKernel)));
	}

	[Test]
	public async Task MontgomeryPairKernelsAreListed()
	{
		await Assert.That(MontgomeryPairKernelCase.All().Select(static kernel => kernel.KernelType.GetGenericTypeDefinition()).Distinct()).IsEquivalentTo(ImplementationsOf(typeof(IMontgomeryPairKernel)));
	}

	[Test]
	public async Task SM9VectorsAreListed()
	{
		SkipUnlessJit();
		Type[] vectors = ImplementationsOf(typeof(ISM9Vector<>));
		IEnumerable<Type> wholeRows = vectors.Where(static type => type.GetProperty(nameof(SM9VectorAvx512.Count))?.GetValue(null) is SM9Lanes<SM9VectorAvx512>.RowLength);

		using (Assert.Multiple())
		{
			await Assert.That(GenericTestTypes(typeof(SM9LanesTest<>))).IsEquivalentTo(vectors);
			await Assert.That(GenericTestTypes(typeof(SM9DoublingLanesTest<>))).IsEquivalentTo(wholeRows);
		}
	}

	[Test]
	public async Task Curve25519VectorFieldsAreListed()
	{
		SkipUnlessJit();
		Type[] implementations = ImplementationsOf(typeof(IField25519x4<>));
		Type[] pointFields = ImplementationsOf(typeof(IEdwardsField25519x4<>));

		using (Assert.Multiple())
		{
			await Assert.That(GenericTestTypes(typeof(Field25519x4Test<>))).IsEquivalentTo(implementations);
			await Assert.That(pointFields.Except(implementations)).IsEquivalentTo([typeof(Field25519x8Avx512)]);
		}
	}

	[Test]
	[Arguments(typeof(MLKemKernelTest<>), typeof(IMLKemKernel))]
	[Arguments(typeof(MLDsaKernelTest<>), typeof(IMLDsaKernel))]
	[Arguments(typeof(SM2Field29LanesTest<>), typeof(ISM2Field29Lanes<>))]
	[Arguments(typeof(Field448x4Test<>), typeof(IField448x4<>))]
	public async Task GenericTestsCoverAllImplementations(Type test, Type contract)
	{
		SkipUnlessJit();
		await Assert.That(GenericTestTypes(test)).IsEquivalentTo(ImplementationsOf(contract));
	}
}
