using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace EndpointAgent.Security;

/// <summary>
/// Empreinte de la CA Vanitas reçue à l'INSTALLATION (propriété MSI <c>CAFINGERPRINT</c>), donc par
/// un autre canal que le réseau. Ferme la confiance au premier contact de l'enrôlement (audit du
/// 2026-12-30) : l'agent acceptait n'importe quel certificat serveur, un attaquant sur le chemin
/// réseau pouvait se faire passer pour Vanitas et piloter le poste en SYSTEM.
/// </summary>
public static class CaPin
{
    /// <summary>SHA-256 du certificat (DER), hexadécimal ; séparateurs et casse ignorés.</summary>
    public static string Normalize(string? fingerprint)
    {
        var hex = (fingerprint ?? "").Replace(":", "").Replace(" ", "").Trim().ToUpperInvariant();
        if (hex.Length != 64 || !hex.All(char.IsAsciiHexDigit))
        {
            throw new InvalidOperationException(
                "Empreinte de la CA absente ou invalide — enrôlement refusé. Copier la commande d'installation " +
                "complète (avec CAFINGERPRINT) depuis la page \"Ajouter un poste\".");
        }
        return hex;
    }

    public static void EnsureMatches(X509Certificate2 caCertificate, string? expectedFingerprint)
    {
        var expected = Normalize(expectedFingerprint);
        var actual = caCertificate.GetCertHashString(HashAlgorithmName.SHA256);
        if (!string.Equals(actual, expected, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException(
                $"La CA présentée par le serveur ({actual}) n'est pas celle attendue ({expected}) — enrôlement " +
                "refusé, token non envoyé. Mauvais serveur, CA régénérée, ou interception réseau.");
        }
    }
}
