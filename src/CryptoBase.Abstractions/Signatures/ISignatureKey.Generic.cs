namespace CryptoBase.Abstractions.Signatures;

/// <summary>
/// Defines a signature key whose type imports it from its DER encodings through <see cref="IDerKey{TSelf}" />.
/// </summary>
/// <typeparam name="TSelf">The implementing type.</typeparam>
public interface ISignatureKey<out TSelf> : ISignatureKey, IDerKey<TSelf> where TSelf : class, ISignatureKey<TSelf>;
