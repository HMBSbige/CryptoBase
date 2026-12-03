using CryptoBase.Abstractions.Kems;
using CryptoBase.Hashes;
using CryptoBase.Hashes.Sha3;
using CryptoBase.Kems.MLKem;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;

namespace CryptoBase.Tests.Kems.MLKem;

internal static class MLKemTestUtils
{
	[UnsafeAccessor(UnsafeAccessorKind.Field, Name = "_key")]
	public static extern ref MLKemKey<MLKem512Parameters> KeyOf(MLKem512 kem);

	[UnsafeAccessor(UnsafeAccessorKind.Field, Name = "_key")]
	public static extern ref MLKemKey<MLKem768Parameters> KeyOf(MLKem768 kem);

	[UnsafeAccessor(UnsafeAccessorKind.Field, Name = "_key")]
	public static extern ref MLKemKey<MLKem1024Parameters> KeyOf(MLKem1024 kem);

	// k, from ek = ByteEncode_12(t̂) ‖ ρ.
	public static int Rank<T>() where T : class, IKem<T>
	{
		return (T.EncapsulationKeyLength - 32) / 384;
	}

	public static int Eta1(int k)
	{
		return k is 2 ? 3 : 2;
	}

	// ML-KEM.Encaps_internal with a chosen m, which IKem does not expose.
	public static (byte[] Ciphertext, byte[] SharedSecret) Encapsulate<T>(T kem, ReadOnlySpan<byte> message) where T : class, IKem<T>
	{
		byte[] ciphertext = new byte[T.CiphertextLength];
		byte[] sharedSecret = new byte[T.SharedSecretLength];

		switch (kem)
		{
			case MLKem512 mlKem512:
			{
				mlKem512.Encapsulate(message, ciphertext, sharedSecret);
				break;
			}
			case MLKem768 mlKem768:
			{
				mlKem768.Encapsulate(message, ciphertext, sharedSecret);
				break;
			}
			case MLKem1024 mlKem1024:
			{
				mlKem1024.Encapsulate(message, ciphertext, sharedSecret);
				break;
			}
			default:
			{
				throw new NotSupportedException(typeof(T).Name);
			}
		}

		return (ciphertext, sharedSecret);
	}

	// dk with coefficients 0 and 2 of ŝ, in two NTT slot pairs, stepped by one mod q; ŝ is outside H(ek), so only the pairwise consistency test finds it.
	// The test misses a slot pair only for a ciphertext whose û is zero in both of its slots, so the two pairs together escape it with probability about q⁻⁴.
	public static byte[] WithAnotherSecretVector(byte[] decapsulationKey)
	{
		byte[] changed = (byte[])decapsulationKey.Clone();

		foreach (int offset in (ReadOnlySpan<int>)[0, 3])
		{
			int coefficient = ((changed[offset] | (changed[offset + 1] & 0x0F) << 8) + 1) % 3329;
			changed[offset] = (byte)coefficient;
			changed[offset + 1] = (byte)(changed[offset + 1] & 0xF0 | coefficient >> 8);
		}

		return changed;
	}

	// encoding with the first ByteEncode_12 coefficient c ≤ 766 at or after offset, a multiple of 3, rewritten as c + q, which still fits in 12 bits and is the same mod q.
	public static byte[] WithUnreducedCoefficient(byte[] encoding, int offset)
	{
		byte[] changed = (byte[])encoding.Clone();

		for (int i = offset; i + 3 <= changed.Length; i += 3)
		{
			int first = changed[i] | (changed[i + 1] & 0x0F) << 8;
			int second = changed[i + 1] >> 4 | changed[i + 2] << 4;

			if (first <= 766)
			{
				first += 3329;
				changed[i] = (byte)first;
				changed[i + 1] = (byte)(changed[i + 1] & 0xF0 | first >> 8);
				return changed;
			}

			if (second <= 766)
			{
				second += 3329;
				changed[i + 1] = (byte)(changed[i + 1] & 0x0F | second << 4);
				changed[i + 2] = (byte)(second >> 4);
				return changed;
			}
		}

		throw new ArgumentException("No coefficient after the offset is at most 766.", nameof(encoding));
	}

	// dk with H(ek) recomputed over its ek, by SHA3-256 of CryptoBase rather than the platform's, which some platforms lack.
	public static byte[] WithRehashedEncapsulationKey(byte[] decapsulationKey, int k)
	{
		byte[] changed = (byte[])decapsulationKey.Clone();
		HashAlgorithm<Sha3_256Core>.HashData(changed.AsSpan(384 * k, 384 * k + 32), changed.AsSpan(768 * k + 32, 32));
		return changed;
	}

	public static MLKemAlgorithm BclAlgorithm<T>() where T : class, IKem<T>
	{
		if (typeof(T) == typeof(MLKem512))
		{
			return MLKemAlgorithm.MLKem512;
		}

		if (typeof(T) == typeof(MLKem768))
		{
			return MLKemAlgorithm.MLKem768;
		}

		return typeof(T) == typeof(MLKem1024) ? MLKemAlgorithm.MLKem1024 : throw new NotSupportedException(typeof(T).Name);
	}
}
