using CryptoBase.Abstractions.KeyAgreements;
using CryptoBase.KeyAgreements.Ecdh;
using CryptoBase.Tests.EllipticCurves;
using System.Security.Cryptography;
using static CryptoBase.Tests.KeyAgreements.Ecdh.EcdhTestUtils;
using static CryptoBase.Tests.KeyAgreements.KeyAgreementTestUtils;
using static CryptoBase.Tests.TestUtils;

namespace CryptoBase.Tests.KeyAgreements.Ecdh;

[GenerateGenericTest(typeof(EcdhP256))]
[GenerateGenericTest(typeof(EcdhP384))]
[GenerateGenericTest(typeof(EcdhP521))]
public class EcdhBclTest<T> where T : class, IKeyAgreement<T>
{
	private const int Iterations = 8;

	[Test]
	public async Task SharedSecretsMatchThePlatform()
	{
		CurveCase curve = CurveOf<T>();
		SkipUnlessSupported(curve);

		for (int i = 0; i < Iterations; ++i)
		{
			using T key = T.GenerateKey();
			using ECDiffieHellman bcl = ECDiffieHellman.Create(BclCurve(curve));
			using ECDiffieHellman ours = ECDiffieHellman.Create(new ECParameters { Curve = BclCurve(curve), Q = Decode(curve, ExportPublicKey(key)) });
			byte[] expected = bcl.DeriveRawSecretAgreement(ours.PublicKey);

			await Assert.That(DeriveSharedSecret(key, Encode(curve, bcl.ExportParameters(false).Q))).IsEquivalentTo(expected, CollectionOrdering.Matching);
		}
	}

	[Test]
	public async Task PrivateKeysMoveBetweenImplementations()
	{
		CurveCase curve = CurveOf<T>();
		SkipUnlessSupported(curve);

		for (int i = 0; i < Iterations; ++i)
		{
			using ECDiffieHellman bcl = ECDiffieHellman.Create(BclCurve(curve));
			using ECDiffieHellman bclPeer = ECDiffieHellman.Create(BclCurve(curve));
			ECParameters parameters = bcl.ExportParameters(true);
			using T fromBcl = T.ImportPrivateKey(Normalize(parameters.D, curve.ScalarLength));

			using T key = T.GenerateKey();
			using ECDiffieHellman toBcl = ECDiffieHellman.Create(new ECParameters { Curve = BclCurve(curve), D = ExportPrivateKey(key), Q = Decode(curve, ExportPublicKey(key)) });
			byte[] peerPublicKey = Encode(curve, bclPeer.ExportParameters(false).Q);

			using (Assert.Multiple())
			{
				await Assert.That(ExportPublicKey(fromBcl)).IsEquivalentTo(Encode(curve, parameters.Q), CollectionOrdering.Matching);
				await Assert.That(DeriveSharedSecret(fromBcl, peerPublicKey)).IsEquivalentTo(bcl.DeriveRawSecretAgreement(bclPeer.PublicKey), CollectionOrdering.Matching);
				await Assert.That(toBcl.DeriveRawSecretAgreement(bclPeer.PublicKey)).IsEquivalentTo(DeriveSharedSecret(key, peerPublicKey), CollectionOrdering.Matching);
			}
		}
	}

	// The platform writes the ECPrivateKey with or without the curve and the public key, which the import takes either way.
	[Test]
	public async Task EncodingsMoveBetweenImplementations()
	{
		CurveCase curve = CurveOf<T>();
		SkipUnlessSupported(curve);

		for (int i = 0; i < Iterations; ++i)
		{
			using ECDiffieHellman bcl = ECDiffieHellman.Create(BclCurve(curve));
			ECParameters parameters = bcl.ExportParameters(true);
			using T fromBcl = T.ImportPkcs8PrivateKey(bcl.ExportPkcs8PrivateKey());
			using T fromBclPublicKey = T.ImportSubjectPublicKeyInfo(bcl.ExportSubjectPublicKeyInfo());

			using T key = T.GenerateKey();
			using ECDiffieHellman fromOurs = ECDiffieHellman.Create();
			using ECDiffieHellman fromOursPublicKey = ECDiffieHellman.Create();
			fromOurs.ImportPkcs8PrivateKey(ExportPkcs8PrivateKey(key), out int read);
			fromOursPublicKey.ImportSubjectPublicKeyInfo(ExportSubjectPublicKeyInfo(key), out int publicKeyRead);

			using (Assert.Multiple())
			{
				await Assert.That(ExportPrivateKey(fromBcl)).IsEquivalentTo(Normalize(parameters.D, curve.ScalarLength), CollectionOrdering.Matching);
				await Assert.That(ExportPublicKey(fromBcl)).IsEquivalentTo(Encode(curve, parameters.Q), CollectionOrdering.Matching);
				await Assert.That(ExportSubjectPublicKeyInfo(fromBclPublicKey)).IsEquivalentTo(bcl.ExportSubjectPublicKeyInfo(), CollectionOrdering.Matching);
				await Assert.That((read, publicKeyRead)).IsEqualTo((key.Pkcs8PrivateKeyLength, key.SubjectPublicKeyInfoLength));
				await Assert.That(Normalize(fromOurs.ExportParameters(true).D, curve.ScalarLength)).IsEquivalentTo(ExportPrivateKey(key), CollectionOrdering.Matching);
				await Assert.That(fromOursPublicKey.ExportSubjectPublicKeyInfo()).IsEquivalentTo(ExportSubjectPublicKeyInfo(key), CollectionOrdering.Matching);
			}
		}
	}
}
