using CryptoBase.Internal;
using System.Runtime.CompilerServices;
using System.Runtime.Intrinsics;

namespace CryptoBase.Tests;

public class AlignedScratchTest
{
	private const int LineLength = 64;

	[Test]
	public async Task ValueStartsOnALineWithinItsStorage()
	{
		await Assert.That(MisplacedOffsets<byte>()).IsEmpty();
		await Assert.That(MisplacedOffsets<InlineArray9<ulong>>()).IsEmpty();
		await Assert.That(MisplacedOffsets<InlineArray16<Vector256<uint>>>()).IsEmpty();
	}

	// Storage at every offset from a line, as a local may start at any of them.
	private static unsafe List<int> MisplacedOffsets<T>() where T : unmanaged
	{
		List<int> misplaced = [];
		byte* memory = stackalloc byte[LineLength + sizeof(AlignedScratch<T>)];

		for (int offset = 0; offset < LineLength; ++offset)
		{
			AlignedScratch<T>* storage = (AlignedScratch<T>*)(memory + offset);
			T* value = (T*)Unsafe.AsPointer(ref AlignedScratch.Start(ref *storage));

			if ((nuint)value % LineLength is not 0 || value < storage || value + 1 > storage + 1)
			{
				misplaced.Add(offset);
			}
		}

		return misplaced;
	}
}
