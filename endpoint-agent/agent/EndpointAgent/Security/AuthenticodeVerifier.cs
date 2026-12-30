using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;

namespace EndpointAgent.Security;

/// <summary>
/// Vérifie la signature Authenticode d'un MSI de mise à jour avant de l'exécuter en SYSTEM (audit du
/// 2026-12-30). Le SHA-256 déjà contrôlé vient du MÊME serveur que le fichier : il détecte une
/// corruption, pas un serveur ou un compte Pandore compromis.
///
/// Deux conditions : signature valide pour Windows, ET signataire présent dans
/// <c>LocalMachine\TrustedPublisher</c> — magasin que seul un administrateur du poste remplit
/// (Intune/GPO), jamais Vanitas. Sans la seconde, n'importe quel éditeur reconnu conviendrait.
/// </summary>
public static class AuthenticodeVerifier
{
    /// <summary>Renvoie <c>null</c> si le fichier est accepté, sinon le motif du refus.</summary>
    public static string? GetRejectionReason(string path)
    {
        using var store = new X509Store(StoreName.TrustedPublisher, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadOnly);
        return GetRejectionReason(path, store.Certificates);
    }

    public static string? GetRejectionReason(string path, X509Certificate2Collection trustedPublishers)
    {
        var fileInfo = new WinTrustFileInfo
        {
            StructSize = (uint)Marshal.SizeOf<WinTrustFileInfo>(),
            FilePath = path,
        };
        var fileInfoPtr = Marshal.AllocHGlobal(Marshal.SizeOf<WinTrustFileInfo>());
        Marshal.StructureToPtr(fileInfo, fileInfoPtr, fDeleteOld: false);
        var data = new WinTrustData
        {
            StructSize = (uint)Marshal.SizeOf<WinTrustData>(),
            UiChoice = UiNone,
            RevocationChecks = RevokeNone,
            UnionChoice = ChoiceFile,
            FileInfo = fileInfoPtr,
            StateAction = StateActionVerify,
            ProviderFlags = CacheOnlyUrlRetrieval,
        };

        try
        {
            var result = WinVerifyTrust(InvalidHandle, GenericVerifyV2, ref data);
            if (result != 0)
            {
                return $"signature absente ou invalide (0x{result:X8})";
            }

            // Signataire lu dans l'état de CETTE vérification, jamais en relisant le fichier.
            using var signer = GetSigner(data.StateData);
            if (signer is null)
            {
                return "signataire illisible";
            }
            return trustedPublishers.Any(c => c.RawDataMemory.Span.SequenceEqual(signer.RawDataMemory.Span))
                ? null
                : $"signataire non approuvé sur ce poste ({signer.Subject}) — importer son certificat dans LocalMachine\\TrustedPublisher";
        }
        finally
        {
            data.StateAction = StateActionClose;
            WinVerifyTrust(InvalidHandle, GenericVerifyV2, ref data);
            Marshal.DestroyStructure<WinTrustFileInfo>(fileInfoPtr);
            Marshal.FreeHGlobal(fileInfoPtr);
        }
    }

    private static X509Certificate2? GetSigner(IntPtr stateData)
    {
        var providerData = WTHelperProvDataFromStateData(stateData);
        if (providerData == IntPtr.Zero) return null;
        var signer = WTHelperGetProvSignerFromChain(providerData, 0, false, 0);
        if (signer == IntPtr.Zero) return null;
        var providerCert = WTHelperGetProvCertFromChain(signer, 0);
        if (providerCert == IntPtr.Zero) return null;
        // CRYPT_PROVIDER_CERT : { DWORD cbStruct; PCCERT_CONTEXT pCert; ... } — pCert est aligné sur
        // la taille d'un pointeur. X509Certificate2 duplique le contexte, valable après la fermeture.
        var context = Marshal.ReadIntPtr(providerCert, IntPtr.Size);
        return context == IntPtr.Zero ? null : new X509Certificate2(context);
    }

    private const uint UiNone = 2;
    private const uint RevokeNone = 0;
    private const uint ChoiceFile = 1;
    private const uint StateActionVerify = 1;
    private const uint StateActionClose = 2;
    private const uint CacheOnlyUrlRetrieval = 0x1000;
    private static readonly IntPtr InvalidHandle = new(-1);
    private static readonly Guid GenericVerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WinTrustFileInfo
    {
        public uint StructSize;
        [MarshalAs(UnmanagedType.LPWStr)] public string FilePath;
        public IntPtr FileHandle;
        public IntPtr KnownSubject;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WinTrustData
    {
        public uint StructSize;
        public IntPtr PolicyCallbackData;
        public IntPtr SipClientData;
        public uint UiChoice;
        public uint RevocationChecks;
        public uint UnionChoice;
        public IntPtr FileInfo;
        public uint StateAction;
        public IntPtr StateData;
        public IntPtr UrlReference;
        public uint ProviderFlags;
        public uint UiContext;
        public IntPtr SignatureSettings;
    }

    [DllImport("wintrust.dll", ExactSpelling = true)]
    private static extern int WinVerifyTrust(IntPtr window, [MarshalAs(UnmanagedType.LPStruct)] Guid action, ref WinTrustData data);

    [DllImport("wintrust.dll", ExactSpelling = true)]
    private static extern IntPtr WTHelperProvDataFromStateData(IntPtr stateData);

    [DllImport("wintrust.dll", ExactSpelling = true)]
    private static extern IntPtr WTHelperGetProvSignerFromChain(
        IntPtr providerData, uint signerIndex, [MarshalAs(UnmanagedType.Bool)] bool counterSigner, uint counterSignerIndex);

    [DllImport("wintrust.dll", ExactSpelling = true)]
    private static extern IntPtr WTHelperGetProvCertFromChain(IntPtr signer, uint certIndex);
}
