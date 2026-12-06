using CryptoBase.EllipticCurves;
using System.Buffers.Binary;
using System.Numerics;

namespace CryptoBase.Tests.EllipticCurves;

internal static class ECTestUtils
{
	internal static void CheckPoint(List<string> failures, ECReference reference, string operation, JacobianValue actual, CurvePoint? expected)
	{
		if (!reference.IsOnJacobianCurve(actual))
		{
			failures.Add($"{operation} gave {actual}, which is not on the curve");
		}
		else if (!reference.Represents(actual, expected))
		{
			failures.Add($"{operation} gave {Show(reference.ToAffine(actual))}, expected {Show(expected)}");
		}
	}

	internal static void CheckSame<T>(List<string> failures, string operation, T actual, T expected)
	{
		if (!EqualityComparer<T>.Default.Equals(actual, expected))
		{
			failures.Add($"{operation} gave {actual}, expected {expected}");
		}
	}

	internal static string Show(CurvePoint? point)
	{
		return point is null ? "O" : $"({point.X:X}, {point.Y:X})";
	}

	internal static TField ToElement<TField>(BigInteger value) where TField : unmanaged, IECField<TField>
	{
		if (!TField.TryImport(CurveCase.EncodeInteger(value, TField.ByteLength), out TField element))
		{
			throw new ArgumentOutOfRangeException(nameof(value), value, "The value is not below p.");
		}

		TField.ToMontgomery(in element, out element);
		return element;
	}

	internal static BigInteger FieldValue<TField>(in TField element) where TField : unmanaged, IECField<TField>
	{
		TField.FromMontgomery(in element, out TField plain);
		byte[] bytes = new byte[TField.ByteLength];
		TField.Export(in plain, bytes);
		return ModulusCase.Decode(bytes);
	}

	internal static FieldElement<TOrder> ToScalar<TOrder>(BigInteger value) where TOrder : unmanaged, IMontgomeryModulus
	{
		if (!FieldElement<TOrder>.TryImport(CurveCase.EncodeInteger(value, TOrder.ByteLength), out FieldElement<TOrder> scalar))
		{
			throw new ArgumentOutOfRangeException(nameof(value), value, "The scalar is not below n.");
		}

		return scalar;
	}

	internal static BigInteger ScalarValue<TOrder>(in FieldElement<TOrder> scalar) where TOrder : unmanaged, IMontgomeryModulus
	{
		byte[] bytes = new byte[TOrder.ByteLength];
		FieldElement<TOrder>.Export(in scalar, bytes);
		return ModulusCase.Decode(bytes);
	}

	internal static AffinePoint<TField> ToPoint<TField>(CurvePoint point) where TField : unmanaged, IECField<TField>
	{
		return new AffinePoint<TField> { X = ToElement<TField>(point.X), Y = ToElement<TField>(point.Y) };
	}

	internal static JacobianPoint<TField> ToPoint<TField>(JacobianValue value) where TField : unmanaged, IECField<TField>
	{
		return new JacobianPoint<TField> { X = ToElement<TField>(value.X), Y = ToElement<TField>(value.Y), Z = ToElement<TField>(value.Z) };
	}

	internal static CurvePoint ToValue<TField>(in AffinePoint<TField> point) where TField : unmanaged, IECField<TField>
	{
		return new CurvePoint(FieldValue(in point.X), FieldValue(in point.Y));
	}

	internal static JacobianValue ToValue<TField>(in JacobianPoint<TField> point) where TField : unmanaged, IECField<TField>
	{
		return new JacobianValue(FieldValue(in point.X), FieldValue(in point.Y), FieldValue(in point.Z));
	}

	// Limbs that are mostly 0, 1, 2^63, 2^64 − 2 or 2^64 − 1 make long carry and borrow chains.
	internal static BigInteger PatternedBelow(Random random, BigInteger bound)
	{
		ReadOnlySpan<ulong> patterns = [0, 1, 1UL << 63, ulong.MaxValue - 1, ulong.MaxValue];
		int bits = (int)bound.GetBitLength();
		BigInteger mask = (BigInteger.One << bits) - 1;
		Span<byte> bytes = stackalloc byte[sizeof(ulong)];

		while (true)
		{
			BigInteger value = 0;

			for (int i = 0; i < (bits + 63) / 64; ++i)
			{
				int pattern = random.Next(patterns.Length + 1);
				random.NextBytes(bytes);
				value = value << 64 | (pattern < patterns.Length ? patterns[pattern] : BinaryPrimitives.ReadUInt64LittleEndian(bytes));
			}

			value &= mask;

			if (value < bound)
			{
				return value;
			}
		}
	}

	// count windows of width bits, each of value window.
	internal static BigInteger Repeat(int window, int width, int count)
	{
		BigInteger result = 0;

		for (int i = 0; i < count; ++i)
		{
			result |= (BigInteger)window << width * i;
		}

		return result;
	}

	// As many windows of Repeat from the bottom as keep the value below bound, for a window other than 0.
	internal static BigInteger RepeatBelow(int window, int width, BigInteger bound, out int count)
	{
		BigInteger result = 0;

		for (count = 0; ; ++count)
		{
			BigInteger next = result | (BigInteger)window << width * count;

			if (next >= bound)
			{
				return result;
			}

			result = next;
		}
	}

	// The digits of ECGroup.Recode for windows of width bits, from [1 − 2^(width − 1), 2^(width − 1)].
	internal static int[] Recode(BigInteger scalar, int width, int count)
	{
		int half = 1 << width - 1;
		int[] digits = new int[count];
		int carry = 0;

		for (int i = 0; i < digits.Length; ++i)
		{
			int value = (int)(scalar >> width * i & (1 << width) - 1) + carry;
			carry = value > half ? 1 : 0;
			digits[i] = value - (carry << width);
		}

		return digits;
	}

	// The sum of the digits of windows start to end − 1 at their weights.
	internal static BigInteger SumOfWindows<T>(ReadOnlySpan<T> digits, int width, int start, int end) where T : IBinaryInteger<T>
	{
		BigInteger sum = 0;

		for (int i = start; i < end; ++i)
		{
			sum += BigInteger.CreateTruncating(digits[i]) << width * i;
		}

		return sum;
	}
}
