using CryptoBase.Abstractions.Signatures;
using CryptoBase.Signatures;
using CryptoBase.Signatures.Ecdsa;
using CryptoBase.Tests.Rsa;
using CryptoBase.X509;
using System.Buffers.Binary;
using System.Security.Cryptography;
using static CryptoBase.Tests.TestUtils;
using static CryptoBase.Tests.X509.TestPki;

namespace CryptoBase.Tests.X509;

public class SignedCertificateTimestampTest
{
	// The certificate of stackoverflow.com and that of its issuer, Let's Encrypt YE1, as the testcase online::stackoverflow.com of x509-limbo had them,
	// kept here with the keys of the logs below, as the testcase changes when the certificate is renewed.
	private const string RealCertificate = "MIIDpjCCAyygAwIBAgISBmByEe6tiXQrWiIs97c0nYIdMAoGCCqGSM49BAMDMDMxCzAJBgNVBAYTAlVTMRYwFAYDVQQKEw1MZXQncyBFbmNyeXB0MQwwCgYDVQQDEwNZRTEwHhcNMjYwODE1MTIzOTA2WhcNMjYxMTEzMTIzOTA1WjAcMRowGAYDVQQDExFzdGFja292ZXJmbG93LmNvbTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABP5ZP5Vu7MJhztzvHduwjgx+U5gpYcTWTpg0cry/ehfh8sOjK459EWAXBs3egH8L8DFGqKnclmF2sOqOwFjCKq2jggI1MIICMTAOBgNVHQ8BAf8EBAMCB4AwEwYDVR0lBAwwCgYIKwYBBQUHAwEwDAYDVR0TAQH/BAIwADAdBgNVHQ4EFgQUYpHXLcynIUCmUXOlw8ofooMjcowwHwYDVR0jBBgwFoAUuyDKRwv+1+Wc+Y8JKqOMN0WxvNgwMwYIKwYBBQUHAQEEJzAlMCMGCCsGAQUFBzAChhdodHRwOi8veWUxLmkubGVuY3Iub3JnLzAxBgNVHREEKjAoghMqLnN0YWNrb3ZlcmZsb3cuY29tghFzdGFja292ZXJmbG93LmNvbTATBgNVHSAEDDAKMAgGBmeBDAECATAuBgNVHR8EJzAlMCOgIaAfhh1odHRwOi8veWUxLmMubGVuY3Iub3JnLzMwLmNybDCCAQ0GCisGAQQB1nkCBAIEgf4EgfsA+QB2AMs49xWJfIShRF9bwd37yW7ymlnNRwppBYWwyxTDFFjnAAABoAWkbPsAAAQDAEcwRQIhAMx+PqXUI8FqEYaUJMJIYzb179sxxbwmcHQ4b+fOhBFwAiB7eNG7me0nvBflJkcOXs3b0M6Kf7qWDiWBUhoFfzpp8AB/AEavhj07PuWfpXfeqCRdNrDZ7SKiI/Rhd0EilFLulVBfAAABoAWkbYEACAAABQAT+yKjBAMASDBGAiEAgRSUr+OH1O1d+TEkxntXdxIg6EadIjhRc0mkvM2fXqsCIQC4X4kznvMZa4Qkz3TmI3lnVtBYo5nAnY5hlXzeV3i7zDAKBggqhkjOPQQDAwNoADBlAjEA1liKDqsZgpDskZxKgeaWZYL5zpYThSorzwVFpdi4WEeFxLhRp2E/H8pGWV6JhLw/AjBVpW1jMJk5UNr94owy4m/gfTP45IqteKfWBwUMpDQdbSatfrWK8/GNYgXjAmRhd2A=";
	private const string RealIssuer = "MIICizCCAhGgAwIBAgIQXd1w3TH4AchcGGp6BLgK/jAKBggqhkjOPQQDAzAuMQswCQYDVQQGEwJVUzENMAsGA1UEChMESVNSRzEQMA4GA1UEAxMHUm9vdCBZRTAeFw0yNTA5MDMwMDAwMDBaFw0yODA5MDIyMzU5NTlaMDMxCzAJBgNVBAYTAlVTMRYwFAYDVQQKEw1MZXQncyBFbmNyeXB0MQwwCgYDVQQDEwNZRTEwdjAQBgcqhkjOPQIBBgUrgQQAIgNiAAQHZVB1/mimla2hfSurylScjPMZaOJXLz/NnAc2sylm8WDyhU9Ccp+zASQi5vSwGGJjSGklkD9fdPR8GpyDIOIjCEfrnbt/v+ZSEPLLEGbaM6EccDbN7p9xteIm2Avf+ryjge4wgeswDgYDVR0PAQH/BAQDAgGGMBMGA1UdJQQMMAoGCCsGAQUFBwMBMBIGA1UdEwEB/wQIMAYBAf8CAQAwHQYDVR0OBBYEFLsgykcL/tflnPmPCSqjjDdFsbzYMB8GA1UdIwQYMBaAFKPIJlqOoUzQNWP8myPIOq5W809WMDIGCCsGAQUFBwEBBCYwJDAiBggrBgEFBQcwAoYWaHR0cDovL3llLmkubGVuY3Iub3JnLzATBgNVHSAEDDAKMAgGBmeBDAECATAnBgNVHR8EIDAeMBygGqAYhhZodHRwOi8veWUuYy5sZW5jci5vcmcvMAoGCCqGSM49BAMDA2gAMGUCMQDgjUEahFT/h3DRakqiPZpLvPgfZwkt6K2EOMmh1nvEzl83eMLYcod4GCl3b0J1Nn0CMBNYmEQJb4CEG5WoOe7aRn/LVKu6saHmHEynI7ysIPd8zQsK1HdmhlHKlw9Z5GpGvA==";

	// The list of that certificate, issued on 2026-08-15, whose second timestamp has extensions.
	private const string RealList =
		"00F9007600CB38F715897C84A1445F5BC1DDFBC96EF29A59CD470A690585B0CB14C31458E7000001A005A46CFB0000040300473045022100CC7E3EA5D423C16A11869424C2486336F5EFDB31C5BC267074386FE7CE84117002207B78D1BB99ED27BC17E526470E5ECDDBD0CE8A7FBA960E2581521A057F3A69F0" +
		"007F0046AF863D3B3EE59FA577DEA8245D36B0D9ED22A223F4617741229452EE95505F000001A005A46D8100080000050013FB22A3040300483046022100811494AFE387D4ED5DF93124C67B57771220E8469D2238517349A4BCCD9F5EAB022100B85F89339EF3196B8424CF74E623796756D058A399C09D8E61957CDE5778BBCC";

	// The keys of the logs of that list, Cloudflare Nimbus2026 and Geomys Tuscolo2026h2, from the log list of Google of 2026-12-04; the identifier of a log is the SHA-256 hash of its key.
	private const string NimbusKey = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE2FxhT6xq0iCATopC9gStS9SxHHmOKTLeaVNZ661488Aq8tARXQV+6+jB0983v5FkRm4OJxPqu29GJ1iG70Ahow==";
	private const string TuscoloKey = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEaA6P0i7JTsd9XfzF1/76avRWA3XXI4NStsFO/aFtBp6SY7olDEMiPSFSxGzFQjKA1r9vgG/oFQwurlWMy9FQNw==";

	// A timestamp as a TLS server or an OCSP response delivers it, with extensions, for a certificate that a CA issued, from random keys:
	// github.com/google/certificate-transparency-go v1.4.0 signed it, and its ctutil.VerifySCT verifies it as an x509_entry and not as a precert_entry.
	private const string DeliveredCertificate = "MIIBeDCCAR6gAwIBAgIBAjAKBggqhkjOPQQDAjAVMRMwEQYDVQQDEwpUZXN0IENUIENBMB4XDTI2MDEwMTAwMDAwMFoXDTM2MDEwMTAwMDAwMFowFTETMBEGA1UEAxMKY3QuZXhhbXBsZTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABC5Uka+wFAxCNehzuSYx/F0CO5Rw/C+3OFeJH0Rm+y3afsyDZgIXRySDZKH/cf9VrsJJCbdkrmBE6tlnrYx6bgCjXzBdMA4GA1UdDwEB/wQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcDATAfBgNVHSMEGDAWgBRGOOXhhNYWqx7fjnH69SVQ4beEtjAVBgNVHREEDjAMggpjdC5leGFtcGxlMAoGCCqGSM49BAMCA0gAMEUCIBNxhJsB+W0RPYqY9+0gnfBxMLxyzTU3biXrvle+4IM7AiEAkJRhNya7wwgFpJAAOMfDRGjC5sT2QvEiRDmwrVAhNTo=";
	private const string DeliveredIssuer = "MIIBWzCCAQGgAwIBAgIBATAKBggqhkjOPQQDAjAVMRMwEQYDVQQDEwpUZXN0IENUIENBMB4XDTI2MDEwMTAwMDAwMFoXDTM2MDEwMTAwMDAwMFowFTETMBEGA1UEAxMKVGVzdCBDVCBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABEp/cKwSxAOB78XRL3yKALYg2ULJSZkg/xdb3Y/VtdSjnO3kxGHPfTlyjMPayj0Jede9RczIyS2gr20iQXi8e56jQjBAMA4GA1UdDwEB/wQEAwICBDAPBgNVHRMBAf8EBTADAQH/MB0GA1UdDgQWBBRGOOXhhNYWqx7fjnH69SVQ4beEtjAKBggqhkjOPQQDAgNIADBFAiEA8o4TkFSqqO8Hqjk5mRf4LwaV7NYsuDh6xrR00yzO3KgCIEZgIpcdumaPkF3S+0iNFTWBByLmFttwUHgexdDjHdaZ";
	private const string DeliveredLogKey = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAETBsiIxyKVec4nc13UIfJsU2vRX20IydmYnagMMnO/wrTDN+UKfNMqSYIoU0rgfixUIinuH1wwDqB+YF50IeWKw==";
	private const string DeliveredTimestamp = "00562391B079840E829171BD69BD34EBBC075A08E6BB8174B2C0AC8785CA70AC92000001A24380200000070000050000002A0403004730450220491B01FBB0D1B8319158040C8D3ED010D8CAF65901131E8D36FCD5C519BA4322022100F1DECCF23F602C2C1E28180B5195863443698EA413EB127F7F2CF39EACAE739B";

	private static readonly byte[] LogId = [.. Enumerable.Range(1, 32).Select(static i => (byte)i)];

	// The members as OpenSSL 3.5.9 prints them for the certificate, with openssl x509 -ext ct_precert_scts.
	[Test]
	public async Task DecodesTheListOfARealCertificate()
	{
		IReadOnlyList<SignedCertificateTimestamp> timestamps = SignedCertificateTimestamp.DecodeList(Convert.FromHexString(RealList));

		using (Assert.Multiple())
		{
			await Assert.That(timestamps.Count).IsEqualTo(2);
			await AssertTimestamp(timestamps[0], "CB38F715897C84A1445F5BC1DDFBC96EF29A59CD470A690585B0CB14C31458E7", new DateTimeOffset(2026, 8, 15, 13, 37, 37, 19, TimeSpan.Zero), "", "3045022100CC7E3EA5D423C16A11869424C2486336F5EFDB31C5BC267074386FE7CE84117002207B78D1BB99ED27BC17E526470E5ECDDBD0CE8A7FBA960E2581521A057F3A69F0");
			await AssertTimestamp(timestamps[1], "46AF863D3B3EE59FA577DEA8245D36B0D9ED22A223F4617741229452EE95505F", new DateTimeOffset(2026, 8, 15, 13, 37, 37, 153, TimeSpan.Zero), "0000050013FB22A3", "3046022100811494AFE387D4ED5DF93124C67B57771220E8469D2238517349A4BCCD9F5EAB022100B85F89339EF3196B8424CF74E623796756D058A399C09D8E61957CDE5778BBCC");
		}

		static async Task AssertTimestamp(SignedCertificateTimestamp timestamp, string logId, DateTimeOffset time, string extensions, string signature)
		{
			await Assert.That(Convert.ToHexString(timestamp.LogId.Span)).IsEqualTo(logId);
			await Assert.That(timestamp.Timestamp).IsEqualTo(time);
			await Assert.That(Convert.ToHexString(timestamp.Extensions.Span)).IsEqualTo(extensions);
			await Assert.That(Convert.ToHexString(timestamp.Signature.Span)).IsEqualTo(signature);
			await Assert.That(timestamp.TryGetSignatureAlgorithm(out SignatureAlgorithm algorithm)).IsTrue();
			await Assert.That(algorithm).IsEqualTo(SignatureAlgorithm.EcdsaSha256);
		}
	}

	// A certificate wraps the list in an OCTET STRING, and its timestamps are slices of the certificate that it decodes once.
	[Test]
	public async Task ACertificateDecodesItsExtensionOnce()
	{
		using Authority root = Authority.CreateRoot();
		byte[] list = Convert.FromHexString(RealList);
		byte[] value = Tlv(0x04, list);
		byte[] trailing = [.. value, 0x05, 0x00];
		Certificate wrapped = root.IssueLeaf(more: [new CertificateExtension(CertificateExtension.SignedCertificateTimestamps, false, value)]);
		Certificate unwrapped = root.IssueLeaf(more: [new CertificateExtension(CertificateExtension.SignedCertificateTimestamps, false, list)]);
		Certificate withMore = root.IssueLeaf(more: [new CertificateExtension(CertificateExtension.SignedCertificateTimestamps, false, trailing)]);

		IReadOnlyList<SignedCertificateTimestamp> timestamps = wrapped.GetSignedCertificateTimestamps() ?? throw new InvalidOperationException();

		using (Assert.Multiple())
		{
			await Assert.That(timestamps.Count).IsEqualTo(2);
			await Assert.That(wrapped.Encoded.Span.Overlaps(timestamps[1].Signature.Span)).IsTrue();
			await Assert.That(wrapped.GetSignedCertificateTimestamps()).IsSameReferenceAs(timestamps);
			await Assert.That(root.Certificate.GetSignedCertificateTimestamps()).IsNull();
			await Assert.That(unwrapped.GetSignedCertificateTimestamps).ThrowsExactly<CryptographicException>();
			await Assert.That(withMore.GetSignedCertificateTimestamps).ThrowsExactly<CryptographicException>();
			await Assert.That(SignedCertificateTimestamp.DecodeExtension(value).Count).IsEqualTo(2);
			await Assert.That(() => SignedCertificateTimestamp.DecodeExtension(list)).ThrowsExactly<ArgumentException>().WithParameterName("value");
			await Assert.That(() => SignedCertificateTimestamp.DecodeExtension(trailing)).ThrowsExactly<ArgumentException>().WithParameterName("value");
		}
	}

	// The timestamps that the certificate of stackoverflow.com embeds verify with the keys of their logs, over its precertificate and the key of its issuer, and with nothing else.
	[Test]
	public async Task VerifiesTheEmbeddedTimestampsOfARealCertificate()
	{
		Certificate leaf = Certificate.Decode(Convert.FromBase64String(RealCertificate));
		Certificate issuer = Certificate.Decode(Convert.FromBase64String(RealIssuer));
		using ISignatureKey nimbus = SignatureKey.ImportSubjectPublicKeyInfo(Convert.FromBase64String(NimbusKey));
		using ISignatureKey tuscolo = SignatureKey.ImportSubjectPublicKeyInfo(Convert.FromBase64String(TuscoloKey));

		IReadOnlyList<SignedCertificateTimestamp> timestamps = leaf.GetSignedCertificateTimestamps() ?? throw new InvalidOperationException();

		using (Assert.Multiple())
		{
			await Assert.That(Convert.ToHexString(leaf.Extensions.Single(static extension => extension.Oid is CertificateExtension.SignedCertificateTimestamps).Value.Span)).IsEqualTo("0481FB" + RealList);
			await Assert.That(timestamps[0].LogId).IsEquivalentTo(SHA256.HashData(Convert.FromBase64String(NimbusKey)), CollectionOrdering.Matching);
			await Assert.That(timestamps[1].LogId).IsEquivalentTo(SHA256.HashData(Convert.FromBase64String(TuscoloKey)), CollectionOrdering.Matching);
			await Assert.That(timestamps[0].VerifyPrecertificateSignature(nimbus, leaf, issuer.PublicKeyInfo)).IsTrue();
			await Assert.That(timestamps[1].VerifyPrecertificateSignature(tuscolo, leaf, issuer.PublicKeyInfo)).IsTrue();
			await Assert.That(timestamps[0].VerifyPrecertificateSignature(tuscolo, leaf, issuer.PublicKeyInfo)).IsFalse();
			await Assert.That(timestamps[1].VerifyPrecertificateSignature(tuscolo, leaf, leaf.PublicKeyInfo)).IsFalse();
			await Assert.That(timestamps[1].VerifyPrecertificateSignature(tuscolo, issuer, issuer.PublicKeyInfo)).IsFalse();
			await Assert.That(timestamps[0].VerifySignature(nimbus, leaf)).IsFalse();
		}
	}

	// A timestamp delivered for a certificate as it is, an x509_entry, verifies with the key of its log over that certificate alone.
	[Test]
	public async Task VerifiesATimestampDeliveredForACertificate()
	{
		Certificate certificate = Certificate.Decode(Convert.FromBase64String(DeliveredCertificate));
		Certificate ca = Certificate.Decode(Convert.FromBase64String(DeliveredIssuer));
		using ISignatureKey log = SignatureKey.ImportSubjectPublicKeyInfo(Convert.FromBase64String(DeliveredLogKey));
		using RSA rsa = RsaTestUtils.CreateBclKey();
		using PlatformRsaKey other = new(rsa);
		SignedCertificateTimestamp delivered = SignedCertificateTimestamp.DecodeList(List(Convert.FromHexString(DeliveredTimestamp)))[0];

		using (Assert.Multiple())
		{
			await Assert.That(delivered.LogId).IsEquivalentTo(SHA256.HashData(Convert.FromBase64String(DeliveredLogKey)), CollectionOrdering.Matching);
			await Assert.That(delivered.VerifySignature(log, certificate)).IsTrue();
			await Assert.That(delivered.VerifySignature(log, ca)).IsFalse();
			await Assert.That(delivered.VerifySignature(other, certificate)).IsFalse();
			await Assert.That(delivered.VerifyPrecertificateSignature(log, certificate, ca.PublicKeyInfo)).IsFalse();
			await Assert.That(() => delivered.VerifySignature(null!, certificate)).ThrowsExactly<ArgumentNullException>();
			await Assert.That(() => delivered.VerifySignature(log, null!)).ThrowsExactly<ArgumentNullException>();
			await Assert.That(() => delivered.VerifyPrecertificateSignature(null!, certificate, ca.PublicKeyInfo)).ThrowsExactly<ArgumentNullException>();
			await Assert.That(() => delivered.VerifyPrecertificateSignature(log, null!, ca.PublicKeyInfo)).ThrowsExactly<ArgumentNullException>();
			await Assert.That(() => delivered.VerifyPrecertificateSignature(log, certificate, null!)).ThrowsExactly<ArgumentNullException>();
		}
	}

	// A timestamp that a TLS extension or an OCSP response delivers for a precertificate, a precert_entry, verifies over the TBSCertificate of a certificate that embeds none as it is.
	[Test]
	public async Task VerifiesATimestampDeliveredForAPrecertificate()
	{
		using Authority root = Authority.CreateRoot();
		using EcdsaP256 log = EcdsaP256.GenerateKey();
		Certificate leaf = root.IssueLeaf();
		ReadOnlySpan<byte> tbs = leaf.TbsCertificate.Span;
		byte[] signed = [0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1, .. SHA256.HashData(root.Certificate.PublicKeyInfo.Encoded.Span), (byte)(tbs.Length >> 16), (byte)(tbs.Length >> 8), (byte)tbs.Length, .. tbs, 0, 0];
		SignedCertificateTimestamp timestamp = SignedCertificateTimestamp.DecodeList(List(Sct(signature: Signatures.SignatureTestUtils.Sign(log, SignatureAlgorithm.EcdsaSha256, signed))))[0];

		using (Assert.Multiple())
		{
			await Assert.That(timestamp.VerifyPrecertificateSignature(log, leaf, root.Certificate.PublicKeyInfo)).IsTrue();
			await Assert.That(timestamp.VerifySignature(log, leaf)).IsFalse();
		}
	}

	// RFC 6962, Sec. 2.1.4: a log signs with ECDSA on P-256 or with RSA and SHA-256, so RSA with SHA-384 is not named.
	// A timestamp of another version is left out, as its fields are not those of version 1, and a time up to the end of the year 9999 decodes.
	[Test]
	public async Task NamesTheSignatureAlgorithmsOfALogAndLeavesOutOtherVersions()
	{
		byte[] list = List(Sct(algorithm: 0x0403), [1, 0xFF], Sct(extensions: [7], algorithm: 0x0401), Sct(milliseconds: 253402300799999, algorithm: 0x0501));

		IReadOnlyList<SignedCertificateTimestamp> timestamps = SignedCertificateTimestamp.DecodeList(list);

		using (Assert.Multiple())
		{
			await Assert.That(timestamps.Count).IsEqualTo(3);
			await Assert.That(timestamps[0].TryGetSignatureAlgorithm(out SignatureAlgorithm ecdsa) && ecdsa is SignatureAlgorithm.EcdsaSha256).IsTrue();
			await Assert.That(timestamps[1].TryGetSignatureAlgorithm(out SignatureAlgorithm rsa) && rsa is SignatureAlgorithm.RsaPkcs1Sha256).IsTrue();
			await Assert.That(timestamps[1].Extensions).IsEquivalentTo((byte[])[7], CollectionOrdering.Matching);
			await Assert.That(timestamps[2].TryGetSignatureAlgorithm(out _)).IsFalse();
			await Assert.That(timestamps[2].Timestamp).IsEqualTo(new DateTimeOffset(9999, 12, 31, 23, 59, 59, 999, TimeSpan.Zero));
		}
	}

	// The algorithms that the public test data has no timestamp of: the structure of RFC 6962, Sec. 3.2, is built here, for a certificate as it is.
	// RFC 6962 does not tie the ECDSA of a log to a hash.
	[Test]
	[Arguments((ushort)0x0401, SignatureAlgorithm.RsaPkcs1Sha256)]
	[Arguments((ushort)0x0503, SignatureAlgorithm.EcdsaSha384)]
	[Arguments((ushort)0x0603, SignatureAlgorithm.EcdsaSha512)]
	public async Task VerifiesTheTimestampOfALogThatSignsWith(ushort code, SignatureAlgorithm algorithm)
	{
		using Authority root = Authority.CreateRoot();
		using RSA rsa = RsaTestUtils.CreateBclKey();
		using ISignatureKey log = algorithm is SignatureAlgorithm.RsaPkcs1Sha256 ? new PlatformRsaKey(rsa) : EcdsaP256.GenerateKey();
		ReadOnlySpan<byte> certificate = root.Certificate.Encoded.Span;
		byte[] signed = [0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, (byte)(certificate.Length >> 16), (byte)(certificate.Length >> 8), (byte)certificate.Length, .. certificate, 0, 1, 7];
		byte[] signature = Signatures.SignatureTestUtils.Sign(log, algorithm, signed);

		IReadOnlyList<SignedCertificateTimestamp> timestamps = SignedCertificateTimestamp.DecodeList(List(Sct(extensions: [7], algorithm: code, signature: signature), Sct(extensions: [8], algorithm: code, signature: signature)));

		using (Assert.Multiple())
		{
			await Assert.That(timestamps[0].TryGetSignatureAlgorithm(out SignatureAlgorithm named) && named == algorithm).IsTrue();
			await Assert.That(timestamps[0].VerifySignature(log, root.Certificate)).IsTrue();
			await Assert.That(timestamps[1].VerifySignature(log, root.Certificate)).IsFalse();
		}
	}

	// RFC 6962, Sec. 3.3: a list has up to 2^16-1 bytes after its length.
	[Test]
	public async Task DecodesTheLongestList()
	{
		byte[] list = List(Sct(signature: new byte[65486]));

		using (Assert.Multiple())
		{
			await Assert.That(list.Length).IsEqualTo(2 + 65535);
			await Assert.That(SignedCertificateTimestamp.DecodeList(list).Count).IsEqualTo(1);
			await Assert.That(SignedCertificateTimestamp.DecodeExtension(Tlv(0x04, list)).Count).IsEqualTo(1);
		}
	}

	public static IEnumerable<Func<(string Case, byte[] List)>> MalformedLists()
	{
		byte[] sct = Sct();

		yield return static () => ("nothing", []);
		yield return static () => ("one byte", [0]);
		yield return static () => ("no timestamp", [0, 0]);
		yield return static () => ("a length beyond the list", [0, 2, 0]);
		yield return () => ("a byte after the list", [.. List(sct), 0]);
		yield return static () => ("a timestamp without a version", [0, 2, 0, 0]);
		yield return () => ("a timestamp cut short", List(sct[..^1]));
		yield return () => ("a timestamp cut in the log's identifier", List(sct[..20]));
		yield return () => ("a timestamp without a signature", List(sct[..43]));
		yield return () => ("a byte after the signature", List([.. sct, 0]));
		yield return static () => ("extensions beyond the timestamp", List(Sct(extensionsLength: 100)));
		yield return static () => ("a time after the year 9999", List(Sct(milliseconds: 253402300800000)));
	}

	[Test]
	[MethodDataSource(nameof(MalformedLists))]
	public async Task RefusesAListThatDoesNotDecode(string @case, byte[] list)
	{
		await Assert.That(() => SignedCertificateTimestamp.DecodeList(list)).ThrowsExactly<ArgumentException>().WithParameterName("source").Because(@case);
	}

	// A SignedCertificateTimestamp of version 1 (RFC 6962, Sec. 3.2), with a signature of 2 bytes unless one is given.
	private static byte[] Sct(ulong milliseconds = 1, byte[]? extensions = null, ushort algorithm = 0x0403, int? extensionsLength = null, byte[]? signature = null)
	{
		extensions ??= [];
		signature ??= new byte[2];
		byte[] sct = new byte[1 + 32 + 8 + 2 + extensions.Length + 2 + 2 + signature.Length];
		LogId.CopyTo(sct, 1);
		BinaryPrimitives.WriteUInt64BigEndian(sct.AsSpan(33), milliseconds);
		BinaryPrimitives.WriteUInt16BigEndian(sct.AsSpan(41), (ushort)(extensionsLength ?? extensions.Length));
		extensions.CopyTo(sct, 43);
		BinaryPrimitives.WriteUInt16BigEndian(sct.AsSpan(43 + extensions.Length), algorithm);
		BinaryPrimitives.WriteUInt16BigEndian(sct.AsSpan(45 + extensions.Length), (ushort)signature.Length);
		signature.CopyTo(sct, 47 + extensions.Length);
		return sct;
	}

	// A SignedCertificateTimestampList of the serialized timestamps.
	private static byte[] List(params byte[][] timestamps)
	{
		byte[] items = [.. timestamps.SelectMany(static timestamp => (byte[])[(byte)(timestamp.Length >> 8), (byte)timestamp.Length, .. timestamp])];
		return [(byte)(items.Length >> 8), (byte)items.Length, .. items];
	}
}
