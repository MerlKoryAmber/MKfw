using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using MkFw.Server.Audit;
using MkFw.Server.Auth.Ad;
using MkFw.Server.Configuration;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;
using MkFw.Server.Pki;
using MkFw.Server.Settings;
using MkFw.Server.Users;
using Microsoft.Extensions.Options;

namespace MkFw.Tests;

public sealed class PanelCertificateSettingsTests : IClassFixture<MkFwWebApplicationFactory>
{
    private readonly MkFwWebApplicationFactory _factory;

    public PanelCertificateSettingsTests(MkFwWebApplicationFactory factory) => _factory = factory;

    [Fact]
    public async Task Users_redirect_to_settings_tab()
    {
        await UnlockAdminAsync();
        var client = AuthTestHelper.CreateClient(_factory);
        var (login, _) = await AuthTestHelper.LoginAsync(client, "admin", "admin");
        Assert.True(login.StatusCode is HttpStatusCode.Redirect or HttpStatusCode.Found or HttpStatusCode.SeeOther);

        var response = await client.GetAsync("/users");
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Equal("/settings?tab=users", response.Headers.Location?.OriginalString);
    }

    [Fact]
    public async Task Operator_denied_users_redirect_and_cert_apply()
    {
        await UnlockAdminAsync();
        await using var scope = _factory.Services.CreateAsyncScope();
        var users = scope.ServiceProvider.GetRequiredService<IUserService>();
        var login = "op_cert_" + Guid.NewGuid().ToString("N")[..6];
        await users.CreateAsync("admin", UserRole.Admin, login, "Op", UserRole.Operator, "Passw0rd!");

        var client = AuthTestHelper.CreateClient(_factory);
        await AuthTestHelper.LoginAsync(client, login, "Passw0rd!");

        // MapGet /users — только Admin
        var usersPage = await client.GetAsync("/users");
        Assert.True(
            usersPage.StatusCode is HttpStatusCode.Forbidden or HttpStatusCode.Redirect,
            $"users: {(int)usersPage.StatusCode}");

        // Сервис сертификата — только SettingsEdit (Admin)
        var svc = CreateIsolatedService(out _);
        var pfx = MakePfx("op");
        var validated = svc.ValidatePfx(pfx, "op", "panel.example.local");
        Assert.True(validated.Ok, validated.ErrorRu);
        await Assert.ThrowsAsync<PanelAccessException>(() =>
            svc.ApplyValidatedAsync(
                validated,
                isPfx: true,
                pfxBytes: pfx,
                pfxPassword: "op",
                certPem: null,
                keyPem: null,
                login,
                UserRole.Operator));
    }

    [Fact]
    public void Validate_wrong_key_fails()
    {
        var (certPem, _, _) = MakePemLeaf(withServerEku: true);
        using var otherKey = RSA.Create(2048);
        var wrongKeyPem = otherKey.ExportPkcs8PrivateKeyPem();

        var svc = CreateIsolatedService(out _);
        var result = svc.ValidatePem(certPem, wrongKeyPem, null, "panel.example.local");
        Assert.False(result.Ok);
        Assert.Contains("ключ", result.ErrorRu!, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Validate_expired_fails()
    {
        var (certPem, keyPem) = MakePemLeafCustom(DateTimeOffset.UtcNow.AddDays(-40), DateTimeOffset.UtcNow.AddDays(-10), serverEku: true);
        var svc = CreateIsolatedService(out _);
        var result = svc.ValidatePem(certPem, keyPem, null, null);
        Assert.False(result.Ok);
        Assert.Contains("истёк", result.ErrorRu!, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Validate_without_server_eku_fails()
    {
        var (certPem, keyPem) = MakePemLeafCustom(
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(30),
            serverEku: false);
        var svc = CreateIsolatedService(out _);
        var result = svc.ValidatePem(certPem, keyPem, null, null);
        Assert.False(result.Ok);
        Assert.Contains("серверн", result.ErrorRu!, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Validate_wrong_pfx_password_fails()
    {
        var pfx = MakePfx("right-pass");
        var svc = CreateIsolatedService(out _);
        var result = svc.ValidatePfx(pfx, "wrong-pass", null);
        Assert.False(result.Ok);
        Assert.Contains("парол", result.ErrorRu!, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Validate_encrypted_pem_key_with_password_ok()
    {
        var (certPem, keyPem) = MakeEncryptedPemLeaf("secret-key");
        var svc = CreateIsolatedService(out _);
        var bad = svc.ValidatePem(certPem, keyPem, "bad", null);
        Assert.False(bad.Ok);

        var ok = svc.ValidatePem(certPem, keyPem, "secret-key", "panel.example.local");
        Assert.True(ok.Ok, ok.ErrorRu);
        Assert.NotNull(ok.Certificate);
        ok.Certificate!.Dispose();
    }

    [Fact]
    public void Validate_pem_without_key_fails()
    {
        var (certPem, _, _) = MakePemLeaf(withServerEku: true);
        var svc = CreateIsolatedService(out _);
        var result = svc.ValidatePem(certPem, "", null, null);
        Assert.False(result.Ok);
        Assert.Contains("ключ", result.ErrorRu!, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Apply_and_revert_updates_provider()
    {
        var svc = CreateIsolatedService(out var provider);
        var builtinTp = provider.Current.Thumbprint;

        var pfx = MakePfx("p@ss");
        var validated = svc.ValidatePfx(pfx, "p@ss", "panel.example.local");
        Assert.True(validated.Ok, validated.ErrorRu);

        await svc.ApplyValidatedAsync(
            validated,
            isPfx: true,
            pfxBytes: pfx,
            pfxPassword: "p@ss",
            certPem: null,
            keyPem: null,
            "admin",
            UserRole.Admin);

        Assert.Equal(PanelCertSource.Uploaded, provider.Current.Source);
        Assert.Equal(validated.Certificate!.Thumbprint, provider.Current.Thumbprint);
        Assert.NotEqual(builtinTp, provider.Current.Thumbprint);

        await svc.RevertToBuiltinAsync("admin", UserRole.Admin);
        Assert.Equal(PanelCertSource.Builtin, provider.Current.Source);
        Assert.Equal(builtinTp, provider.Current.Thumbprint);
    }

    [Fact]
    public async Task Provider_hot_swap_visible_on_tls_handshake()
    {
        var dir = Path.Combine(Path.GetTempPath(), "mkfw-hotswap", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var pki = PkiBootstrap.Ensure(dir);
            var provider = new PanelCertificateProvider(pki.ServerCertificate);
            var firstTp = provider.Current.Thumbprint;

            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            var port = ((IPEndPoint)listener.LocalEndpoint).Port;

            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            var acceptLoop = Task.Run(async () =>
            {
                for (var i = 0; i < 2; i++)
                {
                    using var client = await listener.AcceptTcpClientAsync(cts.Token);
                    using var ssl = new SslStream(client.GetStream());
                    var snap = provider.Current;
                    await ssl.AuthenticateAsServerAsync(
                        new SslServerAuthenticationOptions
                        {
                            ServerCertificate = snap.Certificate,
                        },
                        cts.Token);
                }
            }, cts.Token);

            string ReadThumbprint()
            {
                using var tcp = new TcpClient();
                tcp.Connect(IPAddress.Loopback, port);
                using var ssl = new SslStream(tcp.GetStream(), false, (_, _, _, _) => true);
                ssl.AuthenticateAsClient("localhost");
                return ssl.RemoteCertificate!.GetCertHashString();
            }

            Assert.Equal(firstTp, ReadThumbprint(), StringComparer.OrdinalIgnoreCase);

            var pfx = MakePfx("swap");
            var (cert, _) = PanelCertificateMaterial.LoadPfx(pfx, "swap");
            provider.Replace(new PanelCertificateInfo
            {
                Certificate = cert,
                Source = PanelCertSource.Uploaded,
                UploadedBy = "admin",
                UploadedAt = DateTimeOffset.UtcNow,
            });

            Assert.Equal(cert.Thumbprint, ReadThumbprint(), StringComparer.OrdinalIgnoreCase);
            Assert.NotEqual(firstTp, cert.Thumbprint, StringComparer.OrdinalIgnoreCase);

            await acceptLoop;
            listener.Stop();
        }
        finally
        {
            try { Directory.Delete(dir, true); } catch { /* best-effort */ }
        }
    }

    private IPanelCertificateService CreateIsolatedService(out PanelCertificateProvider provider)
    {
        // Используем общий factory (БД + admin), но свой PKI-каталог и провайдер.
        var scope = _factory.Services.CreateScope();
        var settings = scope.ServiceProvider.GetRequiredService<ISettingsService>();
        var secrets = scope.ServiceProvider.GetRequiredService<ISettingSecretProtector>();
        var audit = scope.ServiceProvider.GetRequiredService<IAuditService>();
        var opts = scope.ServiceProvider.GetRequiredService<IOptions<MkFwOptions>>();
        var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();

        var pkiDir = Path.Combine(Path.GetTempPath(), "mkfw-panelcert-svc", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(pkiDir);
        var pki = PkiBootstrap.Ensure(pkiDir);
        provider = new PanelCertificateProvider(pki.ServerCertificate);
        return new PanelCertificateService(
            provider, pki, settings, secrets, audit, opts, db, NullLogger<PanelCertificateService>.Instance);
    }

    private async Task UnlockAdminAsync()
    {
        await AuthTestHelper.SetSettingAsync(_factory, SettingRegistry.PanelLoginMaxFailedKey, "20");
    }

    private static (string CertPem, string KeyPem, string Thumbprint) MakePemLeaf(bool withServerEku)
    {
        var (certPem, keyPem) = MakePemLeafCustom(
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(60),
            withServerEku);
        using var cert = X509Certificate2.CreateFromPem(certPem, keyPem);
        return (certPem, keyPem, cert.Thumbprint);
    }

    private static (string CertPem, string KeyPem) MakePemLeafCustom(
        DateTimeOffset notBefore,
        DateTimeOffset notAfter,
        bool serverEku)
    {
        using var key = RSA.Create(2048);
        var req = new CertificateRequest("CN=panel.example.local", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName("panel.example.local");
        req.CertificateExtensions.Add(san.Build());
        if (serverEku)
        {
            req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
                [new Oid(PanelCertificateValidator.ServerAuthOid)], critical: true));
        }
        else
        {
            req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
                [new Oid("1.3.6.1.5.5.7.3.2")], critical: true)); // clientAuth only
        }

        using var cert = req.CreateSelfSigned(notBefore, notAfter);
        return (cert.ExportCertificatePem(), key.ExportPkcs8PrivateKeyPem());
    }

    private static (string CertPem, string KeyPem) MakeEncryptedPemLeaf(string password)
    {
        using var key = RSA.Create(2048);
        var req = new CertificateRequest("CN=panel.example.local", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName("panel.example.local");
        req.CertificateExtensions.Add(san.Build());
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            [new Oid(PanelCertificateValidator.ServerAuthOid)], critical: true));
        var now = DateTimeOffset.UtcNow;
        using var cert = req.CreateSelfSigned(now.AddDays(-1), now.AddDays(60));
        var encrypted = key.ExportEncryptedPkcs8PrivateKeyPem(
            password.AsSpan(),
            new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 100_000));
        return (cert.ExportCertificatePem(), encrypted);
    }

    private static byte[] MakePfx(string password)
    {
        using var key = RSA.Create(2048);
        var req = new CertificateRequest("CN=panel.example.local", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName("panel.example.local");
        req.CertificateExtensions.Add(san.Build());
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            [new Oid(PanelCertificateValidator.ServerAuthOid)], critical: true));
        var now = DateTimeOffset.UtcNow;
        using var cert = req.CreateSelfSigned(now.AddDays(-1), now.AddDays(60));
        return cert.Export(X509ContentType.Pfx, password);
    }
}
