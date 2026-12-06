using CryptoBase.Abstractions.Kems;
using CryptoBase.Hashes;
using CryptoBase.Hashes.Sha3;
using CryptoBase.Internal;
using CryptoBase.Kems.MLKem;
using System.Diagnostics.CodeAnalysis;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace CryptoBase.Tests.Kems.MLKem;

internal static class MLKemTestUtils
{
	[UnsafeAccessor(UnsafeAccessorKind.Field, Name = "_key")]
	private static extern ref MLKemKey<MLKem512Parameters> KeyOf(MLKem512 kem);

	[UnsafeAccessor(UnsafeAccessorKind.Field, Name = "_key")]
	private static extern ref MLKemKey<MLKem768Parameters> KeyOf(MLKem768 kem);

	[UnsafeAccessor(UnsafeAccessorKind.Field, Name = "_key")]
	private static extern ref MLKemKey<MLKem1024Parameters> KeyOf(MLKem1024 kem);

	// The number of nonzero elements or set flags in each field of the key an instance holds; arrays receives the arrays it references.
	public static Dictionary<string, int> KeyContents<T>(T kem, List<short[]> arrays) where T : class, IKem<T>
	{
		return kem switch
		{
			MLKem512 mlKem512 => FieldContents(KeyOf(mlKem512), arrays),
			MLKem768 mlKem768 => FieldContents(KeyOf(mlKem768), arrays),
			MLKem1024 mlKem1024 => FieldContents(KeyOf(mlKem1024), arrays),
			_ => throw new NotSupportedException(typeof(T).Name)
		};
	}

	// Whether MLKemKey.ImportPkcs8PrivateKey of encoding into a new key throws, and the contents of the key afterwards; arrays receives the arrays it references.
	public static (bool Thrown, Dictionary<string, int> Contents) ImportPkcs8Into<T>(byte[] encoding, List<short[]> arrays) where T : class, IKem<T>
	{
		return typeof(T) switch
		{
			{ } type when type == typeof(MLKem512) => ImportPkcs8IntoKey<MLKem512Parameters>(encoding, arrays),
			{ } type when type == typeof(MLKem768) => ImportPkcs8IntoKey<MLKem768Parameters>(encoding, arrays),
			{ } type when type == typeof(MLKem1024) => ImportPkcs8IntoKey<MLKem1024Parameters>(encoding, arrays),
			_ => throw new NotSupportedException(typeof(T).Name)
		};
	}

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

	// The DER of each PEM block of an embedded RFC 9935 example file, in order.
	public static byte[][] ReadExamples(string file)
	{
		string text = TestUtils.ReadResource(file);
		List<byte[]> blocks = [];

		while (PemEncoding.TryFind(text, out PemFields fields))
		{
			blocks.Add(Convert.FromBase64String(text[fields.Base64Data]));
			text = text[fields.Location.End..];
		}

		return [.. blocks];
	}

	public static MLKemAlgorithm BclAlgorithm<T>() where T : class, IKem<T>
	{
		return typeof(T) switch
		{
			{ } type when type == typeof(MLKem512) => MLKemAlgorithm.MLKem512,
			{ } type when type == typeof(MLKem768) => MLKemAlgorithm.MLKem768,
			{ } type when type == typeof(MLKem1024) => MLKemAlgorithm.MLKem1024,
			_ => throw new NotSupportedException(typeof(T).Name)
		};
	}

	private static (bool Thrown, Dictionary<string, int> Contents) ImportPkcs8IntoKey<TParameters>(byte[] encoding, List<short[]> arrays) where TParameters : struct, IMLKemParameters
	{
		MLKemKey<TParameters> key = default;
		bool thrown = false;

		try
		{
			key.ImportPkcs8PrivateKey(encoding);
		}
		catch (ArgumentException)
		{
			thrown = true;
		}

		return (thrown, FieldContents(key, arrays));
	}

	private static Dictionary<string, int> FieldContents<[DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicFields | DynamicallyAccessedMemberTypes.NonPublicFields)] TKey>(TKey key, List<short[]> arrays) where TKey : struct
	{
		object state = key;
		Dictionary<string, int> contents = [];

		foreach (FieldInfo field in typeof(TKey).GetFields(BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic))
		{
			object? value = field.GetValue(state);

			switch (value)
			{
				case null:
				{
					contents[field.Name] = 0;
					break;
				}
				case short[] array:
				{
					arrays.Add(array);
					contents[field.Name] = array.Length - array.AsSpan().Count((short)0);
					break;
				}
				case InlineArray32<byte> bytes:
				{
					contents[field.Name] = CountNonZero(bytes);
					break;
				}
				case KeccakSponge<KeccakRate136> sponge:
				{
					contents[field.Name] = CountNonZero(MemoryMarshal.AsBytes(new ReadOnlySpan<KeccakSponge<KeccakRate136>>(in sponge)));
					break;
				}
				case int number:
				{
					contents[field.Name] = number is 0 ? 0 : 1;
					break;
				}
				case bool flag:
				{
					contents[field.Name] = flag ? 1 : 0;
					break;
				}
				default:
				{
					throw new InvalidOperationException($"The test does not know how to check {field.Name}.");
				}
			}
		}

		return contents;
	}

	private static int CountNonZero(ReadOnlySpan<byte> bytes)
	{
		return bytes.Length - bytes.Count((byte)0);
	}
}
