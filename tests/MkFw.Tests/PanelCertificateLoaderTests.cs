using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using MkFw.Server.Pki;

namespace MkFw.Tests;

public sealed class PanelCertificateLoaderTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "mkfw-panelcert", Guid.NewGuid().ToString("N"));

    public PanelCertificateLoaderTests() => Directory.CreateDirectory(_dir);

    [Fact]
    public void Load_ПолнаяЦепочкаPem_ЛистСКлючомИЦепочкаБезЛиста()
    {
        var (certPath, keyPath, caThumbprint) = WriteRsaChain();

        var loaded = PanelCertificateLoader.Load(certPath, keyPath);

        Assert.True(loaded.Certificate.HasPrivateKey);
        Assert.Equal("CN=panel.example.local", loaded.Certificate.Subject);
        var single = Assert.Single(loaded.Chain);
        Assert.Equal(caThumbprint, single.Thumbprint);
    }

    [Fact]
    public void Load_НетФайла_ПонятнаяОшибка()
    {
        var ex = Assert.Throws<InvalidOperationException>(() =>
            PanelCertificateLoader.Load(Path.Combine(_dir, "нет.pem"), Path.Combine(_dir, "нет.key")));
        Assert.Contains("не найден", ex.Message);
    }

    private (string CertPath, string KeyPath, string CaThumbprint) WriteRsaChain()
    {
        using var caKey = RSA.Create(2048);
        var caReq = new CertificateRequest("CN=Test Root CA", caKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        caReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        caReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        var now = DateTimeOffset.UtcNow;
        using var ca = caReq.CreateSelfSigned(now.AddDays(-1), now.AddYears(1));

        using var leafKey = RSA.Create(2048);
        var leafReq = new CertificateRequest("CN=panel.example.local", leafKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName("panel.example.local");
        leafReq.CertificateExtensions.Add(san.Build());
        using var leaf = leafReq.Create(ca, now.AddDays(-1), now.AddDays(30), [1, 2, 3, 4]);

        var certPath = Path.Combine(_dir, "panel.crt.pem");
        var keyPath = Path.Combine(_dir, "panel.key.pem");
        File.WriteAllText(certPath, leaf.ExportCertificatePem() + "\n" + ca.ExportCertificatePem() + "\n");
        File.WriteAllText(keyPath, leafKey.ExportPkcs8PrivateKeyPem());
        return (certPath, keyPath, ca.Thumbprint);
    }

    public void Dispose()
    {
        try
        {
            Directory.Delete(_dir, recursive: true);
        }
        catch
        {
            // best-effort
        }
    }
}
