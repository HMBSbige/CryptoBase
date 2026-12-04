namespace CryptoBase.X509;

/// <summary>
/// Describes the result of matching a host name or mail address against a certificate; see <see cref="Certificate.MatchHostName" /> and <see cref="Certificate.MatchEmailAddress" />.
/// </summary>
/// <remarks>The default value is <see cref="Mismatch" />, so a result that is never set does not accept the identity.</remarks>
public enum IdentityMatch
{
	/// <summary>
	/// The certificate does not identify the host name or mail address.
	/// </summary>
	Mismatch = 0,

	/// <summary>
	/// The certificate identifies the host name or mail address.
	/// </summary>
	Match = 1,

	/// <summary>
	/// The subject alternative name extension does not decode, so the certificate is malformed.
	/// </summary>
	MalformedExtension = 2
}
