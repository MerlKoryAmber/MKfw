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

public sealed class PanelCertificateRound3Tests : IClassFixture<MkFwWebApplicationFactory>
{
    private readonly MkFwWebApplicationFactory _factory;

    public PanelCertificateRound3Tests(MkFwWebApplicationFactory factory) => _factory = factory;

    [Fact]
    public async Task Upload_not_applied_reason_visible_in_new_scope()
    {
        var pkiDir = NewPkiDir();
        try
        {
            var shared = CreateShared(pkiDir);
            var password = "scope-r3";
            var pfx = MakePfx(password, "panel.example.local");
            var validated = shared.Svc.ValidatePfx(pfx, password, null);
            Assert.True(validated.Ok, validated.ErrorRu);
            await shared.Svc.ApplyValidatedAsync(
                validated, true, pfx, password, null, null, "admin", UserRole.Admin);

            var pfxPath = Path.Combine(shared.Pki.PkiDirectory, PanelCertificateMaterial.UploadedPfxFileName);
            await File.WriteAllBytesAsync(pfxPath, [0x00, 0x01, 0x02, 0x03, 0xFF]);

            // Старт в одном scope (как bootstrap).
            var scope1 = CreateServiceOn(shared);
            await scope1.LoadStoredAsync();
            Assert.NotNull(scope1.UploadNotAppliedReasonRu);
            Assert.Contains("не применён при старте", scope1.UploadNotAppliedReasonRu, StringComparison.OrdinalIgnoreCase);
            Assert.NotNull(shared.Provider.UploadNotAppliedAt);

            // Новый scope (цикл вкладки Blazor) — причина в singleton.
            var scope2 = CreateServiceOn(shared);
            Assert.NotNull(scope2.UploadNotAppliedReasonRu);
            Assert.Equal(scope1.UploadNotAppliedReasonRu, scope2.UploadNotAppliedReasonRu);
            Assert.Equal(shared.Provider.UploadNotAppliedReasonRu, scope2.UploadNotAppliedReasonRu);
        }
        finally
        {
            TryDelete(pkiDir);
        }
    }

    [Fact]
    public async Task Corrupt_install_falls_back_to_builtin_without_throw()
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

            // Имитация bootstrap: Loader бросает — ловим, остаёмся на builtin.
            Exception? caught = null;
            try
            {
                _ = PanelCertificateLoader.Load(certPath, keyPath);
            }
            catch (Exception ex)
            {
                caught = ex;
            }

            Assert.NotNull(caught);
            Assert.Equal(PanelCertSource.Builtin, shared.Provider.Current.Source);

            await shared.Svc.LoadStoredAsync();
            Assert.Equal(PanelCertSource.Builtin, shared.Provider.Current.Source);

            await using var scope = _factory.Services.CreateAsyncScope();
            var audit = scope.ServiceProvider.GetRequiredService<IAuditService>();
            var q = await audit.QueryAsync(new AuditQuery
            {
                Actor = "system",
                Action = AuditActions.PanelCertReject,
                PageSize = 10,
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

    [Fact]
    public async Task Revert_checks_install_before_deleting_upload()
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

            var password = "revert-r3";
            var pfx = MakePfx(password, "panel.example.local");
            var validated = shared.Svc.ValidatePfx(pfx, password, null);
            Assert.True(validated.Ok, validated.ErrorRu);
            await shared.Svc.ApplyValidatedAsync(
                validated, true, pfx, password, null, null, "admin", UserRole.Admin);

            var uploadPfx = Path.Combine(shared.Pki.PkiDirectory, PanelCertificateMaterial.UploadedPfxFileName);
            Assert.True(File.Exists(uploadPfx));

            // Битый install → возврат на builtin; файлы upload удаляются только после успешного выбора цели.
            await shared.Svc.RevertToBuiltinAsync("admin", UserRole.Admin);
            Assert.Equal(PanelCertSource.Builtin, shared.Provider.Current.Source);
            Assert.False(File.Exists(uploadPfx));
            Assert.NotNull(shared.Provider.Current.Certificate);

            // Повторный цикл: upload снова, revert снова чистит.
            var pfx2 = MakePfx("again", "panel.example.local");
            var v2 = shared.Svc.ValidatePfx(pfx2, "again", null);
            await shared.Svc.ApplyValidatedAsync(v2, true, pfx2, "again", null, null, "admin", UserRole.Admin);
            Assert.True(File.Exists(uploadPfx));
            await shared.Svc.RevertToBuiltinAsync("admin", UserRole.Admin);
            Assert.False(File.Exists(uploadPfx));
            Assert.Equal(PanelCertSource.Builtin, shared.Provider.Current.Source);
        }
        finally
        {
            TryDelete(pkiDir);
        }
    }

    [Fact]
    public async Task Parallel_apply_from_two_scopes_serializes_on_singleton_gate()
    {
        var pkiDir = NewPkiDir();
        try
        {
            var shared = CreateShared(pkiDir);
            var svcA = CreateServiceOn(shared);
            var svcB = CreateServiceOn(shared);

            var pfxA = MakePfx("par-a", "a.example.local");
            var pfxB = MakePfx("par-b", "b.example.local");
            var va = svcA.ValidatePfx(pfxA, "par-a", null);
            var vb = svcB.ValidatePfx(pfxB, "par-b", null);
            Assert.True(va.Ok && vb.Ok);

            // Держим singleton-gate — Apply из другого scope обязан ждать (не свой SemaphoreSlim).
            await shared.Provider.MutateGate.WaitAsync();
            var blocked = svcA.ApplyValidatedAsync(
                va, true, pfxA, "par-a", null, null, "admin", UserRole.Admin);
            await Task.Delay(150);
            Assert.False(blocked.IsCompleted, "Apply не должен пройти мимо занятого singleton MutateGate");

            var parallel = svcB.ApplyValidatedAsync(
                vb, true, pfxB, "par-b", null, null, "admin", UserRole.Admin);
            await Task.Delay(100);
            Assert.False(parallel.IsCompleted);

            shared.Provider.MutateGate.Release();
            await Task.WhenAll(blocked, parallel);

            Assert.Equal(PanelCertSource.Uploaded, shared.Provider.Current.Source);
            var finalTp = shared.Provider.Current.Thumbprint;
            Assert.True(
                string.Equals(va.Certificate!.Thumbprint, finalTp, StringComparison.OrdinalIgnoreCase)
                || string.Equals(vb.Certificate!.Thumbprint, finalTp, StringComparison.OrdinalIgnoreCase));

            var metaRaw = await shared.Settings.GetStringAsync(PanelCertificateService.MetaKey);
            Assert.Contains(finalTp, metaRaw, StringComparison.OrdinalIgnoreCase);

            var reload = CreateServiceOn(shared);
            await reload.LoadStoredAsync();
            Assert.Equal(finalTp, shared.Provider.Current.Thumbprint, StringComparer.OrdinalIgnoreCase);
        }
        finally
        {
            TryDelete(pkiDir);
        }
    }

    [Fact]
    public async Task Replace_double_swap_schedules_both_retires()
    {
        var dir = NewPkiDir();
        try
        {
            var pki = PkiBootstrap.Ensure(dir);
            var provider = new PanelCertificateProvider(pki.ServerCertificate)
            {
                RetireDelay = TimeSpan.FromSeconds(2),
            };

            // Все сертификаты до первого Replace — RSA/LoadPfx не между Replace и счётчиком.
            var pfx1 = MakePfx("r1", "one.example.local");
            var pfx2 = MakePfx("r2", "two.example.local");
            var pfx3 = MakePfx("r3", "three.example.local");
            var (c1, ch1) = PanelCertificateMaterial.LoadPfx(pfx1, "r1", durable: true);
            var (c2, ch2) = PanelCertificateMaterial.LoadPfx(pfx2, "r2", durable: true);
            var (c3, ch3) = PanelCertificateMaterial.LoadPfx(pfx3, "r3", durable: true);

            provider.Replace(new PanelCertificateInfo
            {
                Certificate = c1,
                Chain = ch1,
                Source = PanelCertSource.Uploaded,
            });
            provider.Replace(new PanelCertificateInfo
            {
                Certificate = c2,
                Chain = ch2,
                Source = PanelCertSource.Uploaded,
            });
            // Builtin не в очереди; после двух Replace uploaded в очереди только c1.
            Assert.Equal(1, provider.PendingRetireCount);

            provider.Replace(new PanelCertificateInfo
            {
                Certificate = c3,
                Chain = ch3,
                Source = PanelCertSource.Uploaded,
            });
            Assert.Equal(2, provider.PendingRetireCount);

            var deadline = DateTime.UtcNow.AddSeconds(10);
            while (provider.PendingRetireCount != 0 && DateTime.UtcNow < deadline)
            {
                await Task.Delay(50);
            }

            Assert.Equal(0, provider.PendingRetireCount);
            Assert.ThrowsAny<CryptographicException>(() => _ = c1.GetCertHash());
            Assert.ThrowsAny<CryptographicException>(() => _ = c2.GetCertHash());
            Assert.NotEmpty(c3.GetCertHash());
        }
        finally
        {
            TryDelete(dir);
        }
    }

    [Fact]
    public async Task Pem_stored_as_pfx_loadstored_same_thumbprint()
    {
        var pkiDir = NewPkiDir();
        try
        {
            var shared = CreateShared(pkiDir);
            var (certPem, keyPem) = MakePemLeaf();
            var validated = shared.Svc.ValidatePem(certPem, keyPem, null, "panel.example.local");
            Assert.True(validated.Ok, validated.ErrorRu);
            var expectedTp = validated.Certificate!.Thumbprint;

            await shared.Svc.ApplyValidatedAsync(
                validated,
                isPfx: false,
                pfxBytes: null,
                pfxPassword: null,
                certPem: certPem,
                keyPem: keyPem,
                "admin",
                UserRole.Admin);

            var pfxPath = Path.Combine(shared.Pki.PkiDirectory, PanelCertificateMaterial.UploadedPfxFileName);
            Assert.True(File.Exists(pfxPath));
            Assert.False(File.Exists(Path.Combine(shared.Pki.PkiDirectory, PanelCertificateMaterial.UploadedCertPemFileName)));

            // Новый экземпляр сервиса/провайдера над теми же файлами.
            var (svc2, provider2, _) = CreateFresh(pkiDir, reusePki: shared.Pki);
            await svc2.LoadStoredAsync();
            Assert.Equal(PanelCertSource.Uploaded, provider2.Current.Source);
            Assert.Equal(expectedTp, provider2.Current.Thumbprint, StringComparer.OrdinalIgnoreCase);
        }
        finally
        {
            TryDelete(pkiDir);
        }
    }

    [Fact]
    public async Task Expired_uploaded_reject_not_duplicated_on_second_load()
    {
        var pkiDir = NewPkiDir();
        try
        {
            var shared = CreateShared(pkiDir);
            // Применяем валидный, затем подменяем файл на истёкший PFX с тем же паролем в meta — проще:
            // создаём истёкший, пишем meta/pfx вручную через Apply невозможно (Validate режет).
            // Путь: Apply живой → портим NotAfter нельзя. Используем LoadUploaded с истёкшим через прямую запись.
            var password = "exp-r3";
            var expiredPfx = MakePfxCustom(
                password,
                "panel.example.local",
                DateTimeOffset.UtcNow.AddDays(-40),
                DateTimeOffset.UtcNow.AddDays(-5));

            // Обходим Validate: пишем PFX и meta напрямую через settings + файл, затем LoadStored.
            var pfxPath = Path.Combine(shared.Pki.PkiDirectory, PanelCertificateMaterial.UploadedPfxFileName);
            await PanelCertificateMaterial.WriteBytesAtomicAsync(pfxPath, expiredPfx, CancellationToken.None);
            await shared.Settings.SetAsync(
                PanelCertificateService.PfxPasswordKey, password, "admin", UserRole.Admin);
            using var probe = X509CertificateLoader.LoadPkcs12(expiredPfx, password);
            var metaJson =
                $"{{\"Source\":\"Uploaded\",\"Format\":\"pfx\",\"Thumbprint\":\"{probe.Thumbprint}\",\"Subject\":\"{probe.Subject}\",\"NotAfterUtc\":\"{probe.NotAfter.ToUniversalTime():o}\",\"UploadedBy\":\"admin\",\"UploadedAtUtc\":\"{DateTimeOffset.UtcNow:o}\"}}";
            await shared.Settings.SetAsync(
                PanelCertificateService.MetaKey, metaJson, "admin", UserRole.Admin);

            await using var auditScope = _factory.Services.CreateAsyncScope();
            var audit = auditScope.ServiceProvider.GetRequiredService<IAuditService>();
            var thumb = probe.Thumbprint;

            async Task<int> CountExpiredRejectsAsync()
            {
                var q = await audit.QueryAsync(new AuditQuery
                {
                    Actor = "system",
                    Action = AuditActions.PanelCertReject,
                    Target = thumb,
                    PageSize = 50,
                });
                return q.Items.Count(e =>
                    e.After != null
                    && e.After.Contains("истёк", StringComparison.OrdinalIgnoreCase)
                    && e.After.Contains("предупреждение при старте", StringComparison.OrdinalIgnoreCase));
            }

            var before = await CountExpiredRejectsAsync();
            await shared.Svc.LoadStoredAsync();
            Assert.Equal(PanelCertSource.Uploaded, shared.Provider.Current.Source);
            Assert.True(shared.Provider.Current.DaysUntilExpiry < 0);
            var afterFirst = await CountExpiredRejectsAsync();
            Assert.Equal(before + 1, afterFirst);

            // Повторный «старт» (новый scope, тот же singleton provider) — та же причина → без новой записи.
            var again = CreateServiceOn(shared);
            await again.LoadStoredAsync();
            var afterSecond = await CountExpiredRejectsAsync();
            Assert.Equal(afterFirst, afterSecond);

            // «Рестарт процесса»: новый provider, та же БД/журналы — снова без дубля.
            var (svc3, _, _) = CreateFresh(pkiDir, reusePki: shared.Pki);
            await svc3.LoadStoredAsync();
            Assert.Equal(afterFirst, await CountExpiredRejectsAsync());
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

    private (IPanelCertificateService Svc, PanelCertificateProvider Provider, PkiBootstrap Pki) CreateFresh(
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
        Path.Combine(Path.GetTempPath(), "mkfw-panelcert-r3", Guid.NewGuid().ToString("N"));

    private static void TryDelete(string dir)
    {
        try { Directory.Delete(dir, true); } catch { /* best-effort */ }
    }

    private static byte[] MakePfx(string password, string cn) =>
        MakePfxCustom(password, cn, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(60));

    private static byte[] MakePfxCustom(
        string password,
        string cn,
        DateTimeOffset notBefore,
        DateTimeOffset notAfter)
    {
        using var key = RSA.Create(2048);
        var req = new CertificateRequest($"CN={cn}", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName(cn);
        req.CertificateExtensions.Add(san.Build());
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            [new Oid(PanelCertificateValidator.ServerAuthOid)], critical: true));
        using var cert = req.CreateSelfSigned(notBefore, notAfter);
        return cert.Export(X509ContentType.Pfx, password);
    }

    private static (string CertPem, string KeyPem) MakePemLeaf()
    {
        using var key = RSA.Create(2048);
        var req = new CertificateRequest(
            "CN=panel.example.local", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName("panel.example.local");
        req.CertificateExtensions.Add(san.Build());
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            [new Oid(PanelCertificateValidator.ServerAuthOid)], critical: true));
        var now = DateTimeOffset.UtcNow;
        using var cert = req.CreateSelfSigned(now.AddDays(-1), now.AddDays(60));
        return (cert.ExportCertificatePem(), key.ExportPkcs8PrivateKeyPem());
    }
}
