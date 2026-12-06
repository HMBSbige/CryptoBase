using System.Security.Cryptography;
using static CryptoBase.Tests.KeyAgreements.Ecdh.EcdhTestUtils;

namespace CryptoBase.Tests.EllipticCurves;

public class ECKeyBclTest
{
	private const int Iterations = 8;

	private static readonly byte[] Message = "message"u8.ToArray();

	[Test]
	[MethodDataSource(typeof(CurveCase), nameof(CurveCase.Curves))]
	public async Task PlatformPrivateKeysGiveTheSamePublicKeys(CurveCase curve)
	{
		SkipUnlessSupported(curve);

		for (int i = 0; i < Iterations; ++i)
		{
			using ECAlgorithm bcl = i % 2 is 0 ? ECDiffieHellman.Create(BclCurve(curve)) : ECDsa.Create(BclCurve(curve));
			ECParameters parameters = bcl.ExportParameters(true);
			KeyCase key = curve.NewKey();

			using (Assert.Multiple())
			{
				await Assert.That(key.TryImportPrivateKey(Normalize(parameters.D, curve.ScalarLength))).IsTrue();
				await Assert.That(key.ExportPublicKey()).IsEquivalentTo(Encode(curve, parameters.Q), CollectionOrdering.Matching);
			}
		}
	}

	[Test]
	[MethodDataSource(typeof(CurveCase), nameof(CurveCase.Curves))]
	public async Task SharedSecretsMatchThePlatform(CurveCase curve)
	{
		SkipUnlessSupported(curve, true);

		for (int i = 0; i < Iterations; ++i)
		{
			using ECDiffieHellman bcl = ECDiffieHellman.Create(BclCurve(curve));
			using ECDiffieHellman bclPeer = ECDiffieHellman.Create(BclCurve(curve));
			KeyCase key = curve.NewKey();
			key.GenerateKey();
			KeyCase fromBcl = curve.NewKey();
			_ = fromBcl.TryImportPrivateKey(Normalize(bcl.ExportParameters(true).D, curve.ScalarLength));
			using ECDiffieHellman ours = ECDiffieHellman.Create(new ECParameters { Curve = BclCurve(curve), Q = Decode(curve, key.ExportPublicKey()) });

			using (Assert.Multiple())
			{
				await Assert.That(key.DeriveSharedSecret(Encode(curve, bcl.ExportParameters(false).Q))).IsEquivalentTo(bcl.DeriveRawSecretAgreement(ours.PublicKey), CollectionOrdering.Matching);
				await Assert.That(fromBcl.DeriveSharedSecret(Encode(curve, bclPeer.ExportParameters(false).Q))).IsEquivalentTo(bcl.DeriveRawSecretAgreement(bclPeer.PublicKey), CollectionOrdering.Matching);
			}
		}
	}

	[Test]
	[MethodDataSource(typeof(CurveCase), nameof(CurveCase.Curves))]
	public async Task PlatformTakesGeneratedKeys(CurveCase curve)
	{
		SkipUnlessSupported(curve, true);

		for (int i = 0; i < Iterations; ++i)
		{
			KeyCase key = curve.NewKey();
			key.GenerateKey();
			ECPoint q = Decode(curve, key.ExportPublicKey());
			ECParameters keyPair = new() { Curve = BclCurve(curve), D = key.ExportPrivateKey(), Q = q };
			using ECDiffieHellman bcl = ECDiffieHellman.Create(keyPair);
			using ECDiffieHellman bclPeer = ECDiffieHellman.Create(BclCurve(curve));
			using ECDsa signer = ECDsa.Create(keyPair);
			using ECDsa verifier = ECDsa.Create(new ECParameters { Curve = BclCurve(curve), Q = q });

			using (Assert.Multiple())
			{
				await Assert.That(key.DeriveSharedSecret(Encode(curve, bclPeer.ExportParameters(false).Q))).IsEquivalentTo(bcl.DeriveRawSecretAgreement(bclPeer.PublicKey), CollectionOrdering.Matching);
				await Assert.That(verifier.VerifyData(Message, signer.SignData(Message, HashAlgorithmName.SHA256), HashAlgorithmName.SHA256)).IsTrue();
			}
		}
	}

	// A platform without the curve throws PlatformNotSupportedException, and one with it may still refuse ECDH or ECDSA on it with a CryptographicException.
	// OpenSSL generates keys on sm2p256v1 but refuses to import them.
	private static void SkipUnlessSupported(CurveCase curve, bool importsKeys = false)
	{
		try
		{
			using ECDiffieHellman key = ECDiffieHellman.Create(BclCurve(curve));
			_ = key.DeriveRawSecretAgreement(key.PublicKey);
			using ECDsa signer = ECDsa.Create(BclCurve(curve));
			_ = signer.SignData(Message, HashAlgorithmName.SHA256);

			if (importsKeys)
			{
				using ECDiffieHellman imported = ECDiffieHellman.Create(key.ExportParameters(true));
			}
		}
		catch (Exception e) when (e is PlatformNotSupportedException or CryptographicException)
		{
			Skip.Test($"The platform has no raw ECDH or ECDSA on {curve.Name}, or does not import its keys: {e.Message}");
		}
	}
}
