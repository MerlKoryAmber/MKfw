using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using MkFw.Server.Pki;

namespace MkFw.Server.Agents;

public static class EnrollOwnership
{
    public static bool TryProve(
        X509Certificate2? clientCert,
        PkiBootstrap pki,
        AgentCertStatusCache certCache,
        Data.Entities.Host existing,
        out string thumbprint)
    {
        thumbprint = "";
        if (clientCert is null || existing.IsRevoked)
        {
            return false;
        }

        if (!ValidateChainToOurCa(pki, clientCert))
        {
            return false;
        }

        var now = DateTimeOffset.UtcNow;
        if (clientCert.NotBefore.ToUniversalTime() > now || clientCert.NotAfter.ToUniversalTime() < now)
        {
            return false;
        }

        var thumb = Convert.ToHexString(clientCert.GetCertHash(HashAlgorithmName.SHA256)).ToUpperInvariant();
        if (!certCache.TryGet(thumb, out var hostId, out var pendingReplacement))
        {
            return false;
        }

        if (pendingReplacement || hostId != existing.Id)
        {
            return false;
        }

        thumbprint = thumb;
        return true;
    }

    public static bool ValidateChainToOurCa(PkiBootstrap pki, X509Certificate2 clientCert)
    {
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Clear();
        chain.ChainPolicy.CustomTrustStore.Add(pki.CaCertificate);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.VerificationTime = DateTime.UtcNow;
        return chain.Build(clientCert);
    }
}
