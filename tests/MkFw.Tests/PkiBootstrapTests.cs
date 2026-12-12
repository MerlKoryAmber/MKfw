using System.Security.Cryptography.X509Certificates;
using MkFw.Server.Pki;

namespace MkFw.Tests;

public sealed class PkiBootstrapTests
{
    [Fact]
    public void Ensure_generates_chain_and_reuses_on_second_start()
    {
        var dataDir = Path.Combine(Path.GetTempPath(), "mkfw-pki-tests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dataDir);

        try
        {
            var first = PkiBootstrap.Ensure(dataDir);
            Assert.NotNull(first.ServerCertificate);
            Assert.NotNull(first.CaCertificate);

            using var chain = new X509Chain();
            chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            chain.ChainPolicy.CustomTrustStore.Add(first.CaCertificate);
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            chain.ChainPolicy.VerificationTime = DateTime.UtcNow;
            Assert.True(chain.Build(first.ServerCertificate), string.Join("; ", chain.ChainStatus.Select(s => s.StatusInformation)));

            var serverThumb1 = first.ServerCertificate.Thumbprint;
            var caThumb1 = first.CaCertificate.Thumbprint;
            first.ServerCertificate.Dispose();
            first.CaCertificate.Dispose();

            var second = PkiBootstrap.Ensure(dataDir);
            Assert.Equal(serverThumb1, second.ServerCertificate.Thumbprint);
            Assert.Equal(caThumb1, second.CaCertificate.Thumbprint);
            second.ServerCertificate.Dispose();
            second.CaCertificate.Dispose();
        }
        finally
        {
            try
            {
                Directory.Delete(dataDir, recursive: true);
            }
            catch
            {
                // ignore
            }
        }
    }
}
