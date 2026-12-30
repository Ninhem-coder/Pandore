using System.Security.Cryptography.X509Certificates;
using EndpointAgent.Security;

namespace EndpointAgent.Tests.Security;

/// <summary>S'appuie sur `dotnet.exe`, signé par Microsoft et présent là où ces tests tournent :
/// aucun certificat à créer ni magasin Windows à modifier.</summary>
public class AuthenticodeVerifierTests
{
    private static readonly string SignedFile =
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "dotnet", "dotnet.exe");

    private static X509Certificate2Collection SignerOf(string path)
    {
#pragma warning disable SYSLIB0057 // seul lecteur du signataire d'un fichier dans .NET
        return new X509Certificate2Collection(new X509Certificate2(X509Certificate.CreateFromSignedFile(path)));
#pragma warning restore SYSLIB0057
    }

    [Fact]
    public void AcceptsAValidSignatureFromAnApprovedPublisher() =>
        Assert.Null(AuthenticodeVerifier.GetRejectionReason(SignedFile, SignerOf(SignedFile)));

    [Fact]
    public void RejectsAValidSignatureFromAnyoneElse() =>
        Assert.Contains("non approuvé", AuthenticodeVerifier.GetRejectionReason(SignedFile, new X509Certificate2Collection()));

    [Fact]
    public void RejectsAnUnsignedFile() =>
        Assert.Contains("absente ou invalide",
            AuthenticodeVerifier.GetRejectionReason(typeof(AuthenticodeVerifierTests).Assembly.Location, SignerOf(SignedFile)));

    [Fact]
    public void RejectsATamperedFile()
    {
        var copy = Path.Combine(Path.GetTempPath(), $"{Guid.NewGuid():N}.exe");
        try
        {
            var bytes = File.ReadAllBytes(SignedFile);
            bytes[bytes.Length / 3] ^= 0xFF;
            File.WriteAllBytes(copy, bytes);
            Assert.Contains("absente ou invalide", AuthenticodeVerifier.GetRejectionReason(copy, SignerOf(SignedFile)));
        }
        finally
        {
            File.Delete(copy);
        }
    }
}
