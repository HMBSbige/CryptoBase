namespace CryptoBase.Hashes.SM3;

// W[0..67] of a block, or of the blocks of a group of lanes, one vector to a word.
[InlineArray(Length)]
internal struct SM3Schedule<T>
{
	internal const int Length = 68;

	private T _element;
}
