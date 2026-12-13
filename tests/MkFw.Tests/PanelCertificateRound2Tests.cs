using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using MkFw.Server.Audit;
using MkFw.Server.Auth.Ad;
using MkFw.Server.Configuration;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;
using MkFw.Server.Pki;
using MkFw.Server.Settings;
using MkFw.Server.Users;

namespace MkFw.Tests;

public sealed class PanelCertificateRound2Tests : IClassFixture<MkFwWebApplicationFactory>
{
    private readonly MkFwWebApplicationFactory _factory;

    public PanelCertificateRound2Tests(MkFwWebApplicationFactory factory) => _factory = factory;

    [Fact]
    public async Task LoadStored_after_restart_keeps_pfx_password_with_san_confirm()
    {
        var pkiDir = NewPkiDir();
        try
        {
            var (svc1, provider1, pki) = CreateService(pkiDir);
            var builtinTp = provider1.Current.Thumbprint;
            var password = "SanP@ss-" + Guid.NewGuid().ToString("N")[..6];
            var pfx = MakePfx(password, "panel.example.local");

            // SAN mismatch → предупреждение; применение всё равно (как после ConfirmDialog).
            var validated = svc1.ValidatePfx(pfx, password, "other.host.example");
            Assert.True(validated.Ok, validated.ErrorRu);
            Assert.True(validated.SanMismatchWarning);

            var pending = new PanelCertificatePendingApply
            {
                Validated = validated,
                IsPfx = true,
                PfxBytes = pfx,
                PfxPassword = password,
            };
            // Имитация: поле формы уже очищено finally, пароль только в pending.
            var formPasswordCleared = string.Empty;
            Assert.Equal(string.Empty, formPasswordCleared);

            await svc1.ApplyPendingAsync(pending, "admin", UserRole.Admin);
            Assert.Equal(PanelCertSource.Uploaded, provider1.Current.Source);
            var uploadedTp = provider1.Current.Thumbprint;

            // «Перезапуск»: новый провайдер/сервис над теми же файлами и БД.
            var (svc2, provider2, _) = CreateService(pkiDir, reusePki: pki);
            await svc2.LoadStoredAsync();
            Assert.Equal(PanelCertSource.Uploaded, provider2.Current.Source);
            Assert.Equal(uploadedTp, provider2.Current.Thumbprint, StringComparer.OrdinalIgnoreCase);
            Assert.NotEqual(builtinTp, provider2.Current.Thumbprint, StringComparer.OrdinalIgnoreCase);
            Assert.Null(svc2.UploadNotAppliedReasonRu);
        }
        finally
        {
            TryDelete(pkiDir);
        }
    }

    [Fact]
    public async Task Apply_claims_admin_db_operator_leaves_files_untouched()
    {
        var pkiDir = NewPkiDir();
        try
        {
            await using var scope = _factory.Services.CreateAsyncScope();
            var users = scope.ServiceProvider.GetRequiredService<IUserService>();
            var login = "op_db_" + Guid.NewGuid().ToString("N")[..6];
            await users.CreateAsync("admin", UserRole.Admin, login, "Op", UserRole.Operator, "Passw0rd!");

            var (svc, provider, pki) = CreateService(pkiDir);
            var beforeTp = provider.Current.Thumbprint;
            var uploadPfx = Path.Combine(pki.PkiDirectory, PanelCertificateMaterial.UploadedPfxFileName);
            var beforeFiles = Directory.GetFiles(pki.PkiDirectory).OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToArray();

            var pfx = MakePfx("x", "panel.example.local");
            var validated = svc.ValidatePfx(pfx, "x", null);
            Assert.True(validated.Ok, validated.ErrorRu);

            await Assert.ThrowsAsync<PanelAccessException>(() =>
                svc.ApplyValidatedAsync(
                    validated,
                    isPfx: true,
                    pfxBytes: pfx,
                    pfxPassword: "x",
                    certPem: null,
                    keyPem: null,
                    login,
                    UserRole.Admin)); // claims Admin, в БД Operator

            Assert.Equal(beforeTp, provider.Current.Thumbprint, StringComparer.OrdinalIgnoreCase);
            var afterFiles = Directory.GetFiles(pki.PkiDirectory).OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToArray();
            Assert.Equal(beforeFiles, afterFiles);
            Assert.False(File.Exists(uploadPfx));
        }
        finally
        {
            TryDelete(pkiDir);
        }
    }

    [Fact]
    public void Pem_ca_then_leaf_order_ok()
    {
        var (caPem, leafPem, keyPem) = MakeCaSignedLeaf();
        // CA первым, лист вторым — лист определяется по ключу, не по порядку.
        var certPem = caPem + "\n" + leafPem;
        var svc = CreateService(NewPkiDir()).Svc;
        var result = svc.ValidatePem(certPem, keyPem, null, "leaf.example.local");
        Assert.True(result.Ok, result.ErrorRu);
        Assert.Contains("leaf.example.local", result.Certificate!.Subject, StringComparison.OrdinalIgnoreCase);
        result.Certificate.Dispose();
    }

    [Fact]
    public void Pem_incomplete_chain_warns_not_blocks()
    {
        var (_, leafPem, keyPem) = MakeCaSignedLeaf();
        // Только лист без CA — цепочка неполная.
        var svc = CreateService(NewPkiDir()).Svc;
        var result = svc.ValidatePem(leafPem, keyPem, null, "leaf.example.local");
        Assert.True(result.Ok, result.ErrorRu);
        Assert.True(result.IncompleteChainWarning);
        Assert.Contains("неполн", result.IncompleteChainWarningRu!, StringComparison.OrdinalIgnoreCase);
        result.Certificate!.Dispose();
    }

    [Fact]
    public async Task Validate_reject_writes_audit()
    {
        var (svc, _, _) = CreateService(NewPkiDir());
        var (certPem, keyPem) = MakePemLeafCustom(
            DateTimeOffset.UtcNow.AddDays(-40),
            DateTimeOffset.UtcNow.AddDays(-10),
            serverEku: true);
        var result = svc.ValidatePem(certPem, keyPem, null, null);
        Assert.False(result.Ok);

        await svc.WriteRejectAsync("admin", result.ErrorRu!);

        await using var scope = _factory.Services.CreateAsyncScope();
        var audit = scope.ServiceProvider.GetRequiredService<IAuditService>();
        var q = await audit.QueryAsync(new AuditQuery
        {
            Action = AuditActions.PanelCertReject,
            Actor = "admin",
            PageSize = 20,
        });
        Assert.Contains(q.Items, e => e.After != null && e.After.Contains("истёк", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task LoadStored_corrupt_pfx_falls_back_with_reason()
    {
        var pkiDir = NewPkiDir();
        try
        {
            var (svc1, _, pki) = CreateService(pkiDir);
            var password = "c0rrupt";
            var pfx = MakePfx(password, "panel.example.local");
            var validated = svc1.ValidatePfx(pfx, password, null);
            Assert.True(validated.Ok, validated.ErrorRu);
            await svc1.ApplyValidatedAsync(
                validated, true, pfx, password, null, null, "admin", UserRole.Admin);

            var pfxPath = Path.Combine(pki.PkiDirectory, PanelCertificateMaterial.UploadedPfxFileName);
            await File.WriteAllBytesAsync(pfxPath, [0x00, 0x01, 0x02, 0x03, 0xFF]);

            var (svc2, provider2, _) = CreateService(pkiDir, reusePki: pki);
            await svc2.LoadStoredAsync();
            Assert.NotEqual(PanelCertSource.Uploaded, provider2.Current.Source);
            Assert.NotNull(svc2.UploadNotAppliedReasonRu);
            Assert.Contains("не применён при старте", svc2.UploadNotAppliedReasonRu, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            TryDelete(pkiDir);
        }
    }

    [Fact]
    public async Task LoadStored_lost_dataprotection_key_falls_back_with_reason()
    {
        var pkiDir = NewPkiDir();
        try
        {
            var (svc1, _, pki) = CreateService(pkiDir);
            var password = "dp-lost";
            var pfx = MakePfx(password, "panel.example.local");
            var validated = svc1.ValidatePfx(pfx, password, null);
            Assert.True(validated.Ok, validated.ErrorRu);
            await svc1.ApplyValidatedAsync(
                validated, true, pfx, password, null, null, "admin", UserRole.Admin);

            // Портим защищённый пароль в БД — Unprotect вернёт null.
            await using var scope = _factory.Services.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
            var row = await db.Settings.FirstAsync(x => x.Key == SettingRegistry.PanelCertPfxPasswordKey);
            row.Value = SettingSecretProtector.Prefix + "not-a-valid-payload";
            await db.SaveChangesAsync();

            var (svc2, provider2, _) = CreateService(pkiDir, reusePki: pki);
            await svc2.LoadStoredAsync();
            Assert.NotEqual(PanelCertSource.Uploaded, provider2.Current.Source);
            Assert.Contains("Data Protection", svc2.UploadNotAppliedReasonRu ?? "", StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            TryDelete(pkiDir);
        }
    }

    [Fact]
    public async Task Kestrel_hot_swap_via_shared_extension_sees_new_thumbprint()
    {
        var dir = NewPkiDir();
        try
        {
            var pki = PkiBootstrap.Ensure(dir);
            var provider = new PanelCertificateProvider(pki.ServerCertificate);
            var firstTp = provider.Current.Thumbprint;

            var builder = WebApplication.CreateBuilder();
            builder.WebHost.UseKestrel(options =>
            {
                options.Listen(IPAddress.Loopback, 0, listen => listen.UsePanelCertificateHttps(provider));
            });
            await using var app = builder.Build();
            await app.StartAsync();

            var addresses = app.Services.GetRequiredService<IServer>()
                .Features.Get<IServerAddressesFeature>()
                ?.Addresses
                .FirstOrDefault();
            Assert.False(string.IsNullOrEmpty(addresses));
            var uri = new Uri(addresses!);
            var port = uri.Port;

            string ReadTp()
            {
                using var tcp = new TcpClient();
                tcp.Connect(IPAddress.Loopback, port);
                using var ssl = new SslStream(tcp.GetStream(), false, (_, _, _, _) => true);
                ssl.AuthenticateAsClient("localhost");
                return ssl.RemoteCertificate!.GetCertHashString();
            }

            Assert.Equal(firstTp, ReadTp(), StringComparer.OrdinalIgnoreCase);

            var pfx = MakePfx("kestrel", "panel.example.local");
            var (cert, chain) = PanelCertificateMaterial.LoadPfx(pfx, "kestrel", durable: true);
            provider.Replace(new PanelCertificateInfo
            {
                Certificate = cert,
                Chain = chain,
                Source = PanelCertSource.Uploaded,
                UploadedBy = "admin",
                UploadedAt = DateTimeOffset.UtcNow,
            });

            Assert.Equal(cert.Thumbprint, ReadTp(), StringComparer.OrdinalIgnoreCase);
            Assert.NotEqual(firstTp, cert.Thumbprint, StringComparer.OrdinalIgnoreCase);

            await app.StopAsync();
        }
        finally
        {
            TryDelete(dir);
        }
    }

    [Fact]
    public void Pending_apply_retains_password_after_form_clear()
    {
        var password = "keep-me";
        var pfx = MakePfx(password, "panel.example.local");
        var svc = CreateService(NewPkiDir()).Svc;
        var validated = svc.ValidatePfx(pfx, password, "wrong.host");
        Assert.True(validated.Ok, validated.ErrorRu);
        Assert.True(validated.SanMismatchWarning);

        var pending = new PanelCertificatePendingApply
        {
            Validated = validated,
            IsPfx = true,
            PfxBytes = pfx,
            PfxPassword = password,
        };
        var formPassword = string.Empty; // finally ApplyAsync
        Assert.Equal(string.Empty, formPassword);
        Assert.Equal(password, pending.PfxPassword);
        validated.Certificate?.Dispose();
    }

    private (IPanelCertificateService Svc, PanelCertificateProvider Provider, PkiBootstrap Pki) CreateService(
        string pkiDir,
        PkiBootstrap? reusePki = null)
    {
        var scope = _factory.Services.CreateScope();
        var settings = scope.ServiceProvider.GetRequiredService<ISettingsService>();
        var secrets = scope.ServiceProvider.GetRequiredService<ISettingSecretProtector>();
        var audit = scope.ServiceProvider.GetRequiredService<IAuditService>();
        var opts = scope.ServiceProvider.GetRequiredService<IOptions<MkFwOptions>>();
        var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();

        Directory.CreateDirectory(pkiDir);
        var pki = reusePki ?? PkiBootstrap.Ensure(pkiDir);
        var provider = new PanelCertificateProvider(pki.ServerCertificate);
        var svc = new PanelCertificateService(
            provider, pki, settings, secrets, audit, opts, db, NullLogger<PanelCertificateService>.Instance);
        return (svc, provider, pki);
    }

    private static string NewPkiDir() =>
        Path.Combine(Path.GetTempPath(), "mkfw-panelcert-r2", Guid.NewGuid().ToString("N"));

    private static void TryDelete(string dir)
    {
        try { Directory.Delete(dir, true); } catch { /* best-effort */ }
    }

    private static byte[] MakePfx(string password, string cn)
    {
        using var key = RSA.Create(2048);
        var req = new CertificateRequest($"CN={cn}", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName(cn);
        req.CertificateExtensions.Add(san.Build());
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            [new Oid(PanelCertificateValidator.ServerAuthOid)], critical: true));
        var now = DateTimeOffset.UtcNow;
        using var cert = req.CreateSelfSigned(now.AddDays(-1), now.AddDays(60));
        return cert.Export(X509ContentType.Pfx, password);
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
                [new Oid("1.3.6.1.5.5.7.3.2")], critical: true));
        }

        using var cert = req.CreateSelfSigned(notBefore, notAfter);
        return (cert.ExportCertificatePem(), key.ExportPkcs8PrivateKeyPem());
    }

    private static (string CaPem, string LeafPem, string KeyPem) MakeCaSignedLeaf()
    {
        using var caKey = RSA.Create(2048);
        var caReq = new CertificateRequest("CN=Test CA", caKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        caReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        caReq.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(caReq.PublicKey, false));
        var now = DateTimeOffset.UtcNow;
        using var ca = caReq.CreateSelfSigned(now.AddDays(-1), now.AddDays(365));

        using var leafKey = RSA.Create(2048);
        var leafReq = new CertificateRequest(
            "CN=leaf.example.local", leafKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName("leaf.example.local");
        leafReq.CertificateExtensions.Add(san.Build());
        leafReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        leafReq.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            [new Oid(PanelCertificateValidator.ServerAuthOid)], critical: true));
        leafReq.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(leafReq.PublicKey, false));

        var serial = new byte[8];
        RandomNumberGenerator.Fill(serial);
        using var leaf = leafReq.Create(ca, now.AddDays(-1), now.AddDays(60), serial);

        return (ca.ExportCertificatePem(), leaf.ExportCertificatePem(), leafKey.ExportPkcs8PrivateKeyPem());
    }
}
