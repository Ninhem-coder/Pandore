using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using EndpointAgent.Security;

namespace EndpointAgent.Tests.Security;

public class CaPinTests
{
    private static X509Certificate2 NewCertificate()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return new CertificateRequest("CN=EndpointAgent Root CA", key, HashAlgorithmName.SHA256)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
    }

    [Fact]
    public void AcceptsTheExpectedCaWhateverTheFormatting()
    {
        using var ca = NewCertificate();
        var hex = ca.GetCertHashString(HashAlgorithmName.SHA256);
        CaPin.EnsureMatches(ca, hex);
        CaPin.EnsureMatches(ca, string.Join(":", hex.ToLowerInvariant().Chunk(2).Select(c => new string(c))));
    }

    [Fact]
    public void RejectsAnotherCaWithTheSameName()
    {
        using var expected = NewCertificate();
        using var impostor = NewCertificate();
        Assert.Throws<InvalidOperationException>(
            () => CaPin.EnsureMatches(impostor, expected.GetCertHashString(HashAlgorithmName.SHA256)));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("ABCD")]
    [InlineData("ZZ00000000000000000000000000000000000000000000000000000000000000")]
    public void RejectsAMissingOrMalformedFingerprint(string? fingerprint)
    {
        using var ca = NewCertificate();
        Assert.Throws<InvalidOperationException>(() => CaPin.EnsureMatches(ca, fingerprint));
    }
}
