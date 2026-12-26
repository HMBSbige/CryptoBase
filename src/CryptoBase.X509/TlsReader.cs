using System.Numerics;

namespace CryptoBase.X509;

// Reads the structures of the TLS presentation language (RFC 9846, Sec. 3) that certificates carry, in order; the byte strings that it returns are slices of the source.
// Input that ends early throws AsnContentException, as malformed input of DerReader does, so that what decodes a certificate handles one exception.
internal struct TlsReader(ReadOnlyMemory<byte> source)
{
	private ReadOnlyMemory<byte> _remaining = source;

	public readonly bool HasData => !_remaining.IsEmpty;

	public readonly void ThrowIfNotEmpty()
	{
		if (HasData)
		{
			throw new AsnContentException();
		}
	}

	public ReadOnlyMemory<byte> ReadBytes(int length)
	{
		if (length > _remaining.Length)
		{
			throw new AsnContentException();
		}

		ReadOnlyMemory<byte> bytes = _remaining.Slice(0, length);
		_remaining = _remaining.Slice(length);
		return bytes;
	}

	public byte ReadUInt8()
	{
		return ReadUInt<byte>(1);
	}

	public ushort ReadUInt16()
	{
		return ReadUInt<ushort>(2);
	}

	public ulong ReadUInt48()
	{
		return ReadUInt<ulong>(6);
	}

	public ulong ReadUInt64()
	{
		return ReadUInt<ulong>(8);
	}

	// opaque<0..2^8-1>.
	public ReadOnlyMemory<byte> ReadVector8()
	{
		return ReadBytes(ReadUInt<int>(1));
	}

	// opaque<0..2^16-1>.
	public ReadOnlyMemory<byte> ReadVector16()
	{
		return ReadBytes(ReadUInt<int>(2));
	}

	// opaque<0..2^24-1>.
	public ReadOnlyMemory<byte> ReadVector24()
	{
		return ReadBytes(ReadUInt<int>(3));
	}

	private T ReadUInt<T>(int size) where T : IBinaryInteger<T>
	{
		return T.ReadBigEndian(ReadBytes(size).Span, isUnsigned: true);
	}
}
