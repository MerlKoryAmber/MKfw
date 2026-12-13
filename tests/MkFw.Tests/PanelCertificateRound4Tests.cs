using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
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

public sealed class PanelCertificateRound4Tests : IClassFixture<MkFwWebApplicationFactory>
{
    private readonly MkFwWebApplicationFactory _factory;

    public PanelCertificateRound4Tests(MkFwWebApplicationFactory factory) => _factory = factory;

    [Fact]
    public async Task Corrupt_install_reason_visible_in_new_scope_and_hides_install_revert()
    {
        var pkiDir = NewPkiDir();
        var installDir = Path.Combine(pkiDir, "install");
        Directory.CreateDirectory(installDir);
        var certPath = Path.Combine(installDir, "panel.crt");
        var keyPath = Path.Combine(installDir, "panel.key");
        await File.WriteAllTextAsync(certPath, "not-a-pem");
        await File.WriteAllTextAsync(keyPath, "not-a-key");

        try
        {
            var shared = CreateShared(pkiDir, new MkFwOptions
            {
                PanelCertificatePath = certPath,
                PanelCertificateKeyPath = keyPath,
            });

            await shared.Svc.LoadStoredAsync();
            Assert.Equal(PanelCertSource.Builtin, shared.Provider.Current.Source);
            Assert.NotNull(shared.Provider.InstallNotLoadedReasonRu);
            Assert.False(shared.Svc.HasInstallCertificate);
            Assert.NotNull(shared.Svc.InstallNotLoadedReasonRu);
            Assert.StartsWith(
                "Сертификат установки не загружен:",
                shared.Svc.InstallNotLoadedReasonRu,
                StringComparison.Ordinal);

            // Новый scope (цикл вкладки) — причина в singleton.
            var scope2 = CreateServiceOn(shared);
            Assert.False(scope2.HasInstallCertificate);
            Assert.Equal(shared.Svc.InstallNotLoadedReasonRu, scope2.InstallNotLoadedReasonRu);
            Assert.StartsWith(
                "Сертификат установки не загружен:",
                scope2.InstallNotLoadedReasonRu!,
                StringComparison.Ordinal);
            Assert.Contains(
                shared.Provider.InstallNotLoadedReasonRu!,
                scope2.InstallNotLoadedReasonRu!,
                StringComparison.Ordinal);
        }
        finally
        {
            TryDelete(pkiDir);
        }
    }

    [Fact]
    public async Task Revert_with_corrupt_install_writes_audit_reason()
    {
        var pkiDir = NewPkiDir();
        var installDir = Path.Combine(pkiDir, "install");
        Directory.CreateDirectory(installDir);
        var certPath = Path.Combine(installDir, "panel.crt");
        var keyPath = Path.Combine(installDir, "panel.key");
        await File.WriteAllTextAsync(certPath, "broken");
        await File.WriteAllTextAsync(keyPath, "broken");

        try
        {
            var shared = CreateShared(pkiDir, new MkFwOptions
            {
                PanelCertificatePath = certPath,
                PanelCertificateKeyPath = keyPath,
            });

            var password = "revert-r4";
            var pfx = MakePfx(password, "panel.example.local");
            var validated = shared.Svc.ValidatePfx(pfx, password, null);
            Assert.True(validated.Ok, validated.ErrorRu);
            await shared.Svc.ApplyValidatedAsync(
                validated, true, pfx, password, null, null, "admin", UserRole.Admin);
            Assert.Equal(PanelCertSource.Uploaded, shared.Provider.Current.Source);

            await shared.Svc.RevertToBuiltinAsync("admin", UserRole.Admin);
            Assert.Equal(PanelCertSource.Builtin, shared.Provider.Current.Source);
            Assert.False(shared.Svc.HasInstallCertificate);
            Assert.NotNull(shared.Svc.InstallNotLoadedReasonRu);

            await using var scope = _factory.Services.CreateAsyncScope();
            var audit = scope.ServiceProvider.GetRequiredService<IAuditService>();
            var q = await audit.QueryAsync(new AuditQuery
            {
                Actor = "admin",
                Action = AuditActions.PanelCertRevert,
                PageSize = 20,
            });
            Assert.Contains(
                q.Items,
                e => e.After != null
                     && e.After.Contains("сертификат установки не загружен", StringComparison.OrdinalIgnoreCase));
        }
        finally
        {
            TryDelete(pkiDir);
        }
    }

    private SharedCtx CreateShared(string pkiDir, MkFwOptions? optsOverride = null)
    {
        var scope = _factory.Services.CreateScope();
        var settings = scope.ServiceProvider.GetRequiredService<ISettingsService>();
        var secrets = scope.ServiceProvider.GetRequiredService<ISettingSecretProtector>();
        var audit = scope.ServiceProvider.GetRequiredService<IAuditService>();
        var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
        IOptions<MkFwOptions> opts = optsOverride is null
            ? scope.ServiceProvider.GetRequiredService<IOptions<MkFwOptions>>()
            : Options.Create(optsOverride);

        Directory.CreateDirectory(pkiDir);
        var pki = PkiBootstrap.Ensure(pkiDir);
        var provider = new PanelCertificateProvider(pki.ServerCertificate);
        var svc = new PanelCertificateService(
            provider, pki, settings, secrets, audit, opts, db, NullLogger<PanelCertificateService>.Instance);
        return new SharedCtx(svc, provider, pki, settings, secrets, audit, opts, db);
    }

    private IPanelCertificateService CreateServiceOn(SharedCtx shared)
    {
        var scope = _factory.Services.CreateScope();
        var settings = scope.ServiceProvider.GetRequiredService<ISettingsService>();
        var secrets = scope.ServiceProvider.GetRequiredService<ISettingSecretProtector>();
        var audit = scope.ServiceProvider.GetRequiredService<IAuditService>();
        var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
        return new PanelCertificateService(
            shared.Provider,
            shared.Pki,
            settings,
            secrets,
            audit,
            shared.Opts,
            db,
            NullLogger<PanelCertificateService>.Instance);
    }

    private sealed record SharedCtx(
        IPanelCertificateService Svc,
        PanelCertificateProvider Provider,
        PkiBootstrap Pki,
        ISettingsService Settings,
        ISettingSecretProtector Secrets,
        IAuditService Audit,
        IOptions<MkFwOptions> Opts,
        MkFwDbContext Db);

    private static string NewPkiDir() =>
        Path.Combine(Path.GetTempPath(), "mkfw-panelcert-r4", Guid.NewGuid().ToString("N"));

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
}
