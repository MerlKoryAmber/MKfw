using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.Extensions.Options;
using MkFw.Server.Audit;
using MkFw.Server.Auth;
using MkFw.Server.Auth.Ad;
using MkFw.Server.Configuration;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;
using MkFw.Server.Settings;
using MkFw.Server.Users;

namespace MkFw.Server.Pki;

public interface IPanelCertificateService
{
    PanelCertificateInfo GetCurrent();

    /// <summary>Почему загруженный не действует (старт / повреждение) — для шапки вкладки.</summary>
    string? UploadNotAppliedReasonRu { get; }

    /// <summary>Почему сертификат установки не загружен — для шапки вкладки (singleton).</summary>
    string? InstallNotLoadedReasonRu { get; }

    /// <summary>Предупреждения по действующему сертификату (срок и т.п.).</summary>
    string? ActiveWarningRu { get; }

    /// <summary>Есть рабочий сертификат установки — кнопка «Вернуть…» ведёт на него.</summary>
    bool HasInstallCertificate { get; }

    PanelCertificateValidationResult ValidatePfx(byte[] pfxBytes, string? password, string? panelHostHint);

    PanelCertificateValidationResult ValidatePem(
        string certPem,
        string keyPem,
        string? keyPassword,
        string? panelHostHint);

    Task WriteRejectAsync(
        string actorLogin,
        string reasonRu,
        string? thumbprint = null,
        CancellationToken cancellationToken = default);

    Task ApplyValidatedAsync(
        PanelCertificateValidationResult validated,
        bool isPfx,
        byte[]? pfxBytes,
        string? pfxPassword,
        string? certPem,
        string? keyPem,
        string actorLogin,
        UserRole actorRole,
        CancellationToken cancellationToken = default);

    Task ApplyPendingAsync(
        PanelCertificatePendingApply pending,
        string actorLogin,
        UserRole actorRole,
        CancellationToken cancellationToken = default);

    Task RevertToBuiltinAsync(string actorLogin, UserRole actorRole, CancellationToken cancellationToken = default);

    Task LoadStoredAsync(CancellationToken cancellationToken = default);
}

public sealed partial class PanelCertificateService(
    PanelCertificateProvider provider,
    PkiBootstrap pki,
    ISettingsService settings,
    ISettingSecretProtector secrets,
    IAuditService audit,
    IOptions<MkFwOptions> options,
    MkFwDbContext db,
    ILogger<PanelCertificateService> logger) : IPanelCertificateService
{
    public static string MetaKey => SettingRegistry.PanelCertMetaKey;
    public static string PfxPasswordKey => SettingRegistry.PanelCertPfxPasswordKey;

    private string? _activeWarningRu;

    public string? UploadNotAppliedReasonRu => provider.UploadNotAppliedReasonRu;

    public string? InstallNotLoadedReasonRu
    {
        get
        {
            var reason = provider.InstallNotLoadedReasonRu;
            return string.IsNullOrWhiteSpace(reason)
                ? null
                : "Сертификат установки не загружен: " + reason;
        }
    }

    public string? ActiveWarningRu => _activeWarningRu;

    public bool HasInstallCertificate =>
        !string.IsNullOrWhiteSpace(options.Value.PanelCertificatePath)
        && string.IsNullOrWhiteSpace(provider.InstallNotLoadedReasonRu);

    public PanelCertificateInfo GetCurrent()
    {
        var info = provider.Current;
        RefreshActiveWarning(info);
        return info;
    }

    public PanelCertificateValidationResult ValidatePfx(byte[] pfxBytes, string? password, string? panelHostHint)
    {
        try
        {
            // EphemeralKeySet при проверке — где поддерживается (*nix). На Windows SslStream
            // с ephemeral-ключом рвёт пробное рукопожатие → сразу durable (UserKeySet).
            if (!OperatingSystem.IsWindows())
            {
                var (probe, probeChain) = PanelCertificateMaterial.LoadPfx(pfxBytes, password, durable: false);
                using (probe)
                {
                    var probed = PanelCertificateValidator.ValidateLoaded(probe, probeChain, panelHostHint);
                    if (!probed.Ok)
                    {
                        return probed;
                    }
                }
            }

            var (cert, chain) = PanelCertificateMaterial.LoadPfx(pfxBytes, password, durable: true);
            return PanelCertificateValidator.ValidateLoaded(cert, chain, panelHostHint);
        }
        catch (InvalidOperationException ex)
        {
            return PanelCertificateValidationResult.Fail(ex.Message);
        }
    }

    public PanelCertificateValidationResult ValidatePem(
        string certPem,
        string keyPem,
        string? keyPassword,
        string? panelHostHint)
    {
        try
        {
            if (!OperatingSystem.IsWindows())
            {
                var (probe, probeChain) = PanelCertificateMaterial.LoadPem(certPem, keyPem, keyPassword, durable: false);
                using (probe)
                {
                    var probed = PanelCertificateValidator.ValidateLoaded(probe, probeChain, panelHostHint);
                    if (!probed.Ok)
                    {
                        return probed;
                    }
                }
            }

            var (cert, chain) = PanelCertificateMaterial.LoadPem(certPem, keyPem, keyPassword, durable: true);
            return PanelCertificateValidator.ValidateLoaded(cert, chain, panelHostHint);
        }
        catch (InvalidOperationException ex)
        {
            return PanelCertificateValidationResult.Fail(ex.Message);
        }
    }

    public Task WriteRejectAsync(
        string actorLogin,
        string reasonRu,
        string? thumbprint = null,
        CancellationToken cancellationToken = default) =>
        audit.WriteAsync(
            string.IsNullOrWhiteSpace(actorLogin) ? "system" : actorLogin,
            AuditActions.PanelCertReject,
            thumbprint,
            after: TruncateAudit(reasonRu),
            cancellationToken: cancellationToken);

    public Task ApplyPendingAsync(
        PanelCertificatePendingApply pending,
        string actorLogin,
        UserRole actorRole,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(pending);
        return ApplyValidatedAsync(
            pending.Validated,
            pending.IsPfx,
            pending.PfxBytes,
            pending.PfxPassword,
            pending.CertPem,
            pending.KeyPem,
            actorLogin,
            actorRole,
            cancellationToken);
    }

    public async Task ApplyValidatedAsync(
        PanelCertificateValidationResult validated,
        bool isPfx,
        byte[]? pfxBytes,
        string? pfxPassword,
        string? certPem,
        string? keyPem,
        string actorLogin,
        UserRole actorRole,
        CancellationToken cancellationToken = default)
    {
        // Права по БД — первой строкой, до любых файловых операций.
        await ActorGuard.RequirePermissionAsync(
                db, actorLogin, actorRole, PanelPermissions.SettingsEdit, cancellationToken)
            .ConfigureAwait(false);

        if (!validated.Ok || validated.Certificate is null)
        {
            await WriteRejectAsync(
                    actorLogin,
                    validated.ErrorRu ?? "отказ проверки",
                    validated.Certificate?.Thumbprint,
                    cancellationToken)
                .ConfigureAwait(false);
            throw new InvalidOperationException(validated.ErrorRu ?? "Сертификат не прошёл проверку.");
        }

        await provider.MutateGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var cert = validated.Certificate;
            var chain = validated.Chain;
            var pkiDir = pki.PkiDirectory;
            PanelCertificateMaterial.EnsurePkiDirectoryPermissions(pkiDir);

            // Единый формат на диске: PFX + пароль в Data Protection (PEM тоже сохраняем как PFX).
            byte[] storePfx;
            string storePassword;
            if (isPfx)
            {
                ArgumentNullException.ThrowIfNull(pfxBytes);
                storePfx = pfxBytes;
                storePassword = pfxPassword ?? string.Empty;
            }
            else
            {
                storePassword = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
                storePfx = PanelCertificateMaterial.ExportPfx(cert, chain, storePassword);
            }

            var pfxPath = Path.Combine(pkiDir, PanelCertificateMaterial.UploadedPfxFileName);
            await PanelCertificateMaterial.WriteBytesAtomicAsync(pfxPath, storePfx, cancellationToken)
                .ConfigureAwait(false);

            // Пароль → метаданные (после атомарной записи файла).
            await settings.SetAsync(PfxPasswordKey, storePassword, actorLogin, actorRole, cancellationToken)
                .ConfigureAwait(false);

            RemoveLegacyPemUploads(pkiDir);

            var uploadedAt = DateTimeOffset.UtcNow;
            var meta = new PanelCertMeta
            {
                Source = nameof(PanelCertSource.Uploaded),
                Format = "pfx",
                Thumbprint = cert.Thumbprint,
                Subject = cert.Subject,
                NotAfterUtc = cert.NotAfter.ToUniversalTime(),
                UploadedBy = actorLogin,
                UploadedAtUtc = uploadedAt,
            };
            await settings.SetAsync(MetaKey, JsonSerializer.Serialize(meta), actorLogin, actorRole, cancellationToken)
                .ConfigureAwait(false);

            provider.Replace(new PanelCertificateInfo
            {
                Certificate = cert,
                Chain = chain,
                Source = PanelCertSource.Uploaded,
                UploadedBy = actorLogin,
                UploadedAt = uploadedAt,
            });

            provider.ClearUploadNotApplied();
            RefreshActiveWarning(provider.Current);

            await audit.WriteAsync(
                    actorLogin,
                    AuditActions.PanelCertUpload,
                    cert.Thumbprint,
                    after: $"{cert.Subject}; до {cert.NotAfter:dd.MM.yyyy}",
                    cancellationToken: cancellationToken)
                .ConfigureAwait(false);
        }
        finally
        {
            provider.MutateGate.Release();
        }
    }

    public async Task RevertToBuiltinAsync(
        string actorLogin,
        UserRole actorRole,
        CancellationToken cancellationToken = default)
    {
        await ActorGuard.RequirePermissionAsync(
                db, actorLogin, actorRole, PanelPermissions.SettingsEdit, cancellationToken)
            .ConfigureAwait(false);

        await provider.MutateGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            // Сначала убедиться, что цель возврата загружается — иначе не трогаем файлы upload.
            var install = TryLoadInstall(options.Value, out var installError);
            PanelCertificateInfo target;
            PanelCertMeta meta;
            string? revertAfterExtra = null;
            if (install is not null)
            {
                provider.ClearInstallNotLoaded();
                target = install;
                meta = new PanelCertMeta
                {
                    Source = nameof(PanelCertSource.Install),
                    Format = "pem",
                    Thumbprint = install.Certificate.Thumbprint,
                    Subject = install.Certificate.Subject,
                    NotAfterUtc = install.Certificate.NotAfter.ToUniversalTime(),
                };
            }
            else
            {
                if (!string.IsNullOrWhiteSpace(installError))
                {
                    provider.SetInstallNotLoaded(installError);
                    revertAfterExtra = "сертификат установки не загружен: " + installError;
                    logger.LogWarning(
                        "Возврат: сертификат установки не загружен ({Error}) — используем встроенный",
                        installError);
                }
                else
                {
                    provider.ClearInstallNotLoaded();
                }

                target = new PanelCertificateInfo
                {
                    Certificate = pki.ServerCertificate,
                    Source = PanelCertSource.Builtin,
                };
                meta = new PanelCertMeta
                {
                    Source = nameof(PanelCertSource.Builtin),
                    Format = "",
                    Thumbprint = pki.ServerCertificate.Thumbprint,
                    Subject = pki.ServerCertificate.Subject,
                    NotAfterUtc = pki.ServerCertificate.NotAfter.ToUniversalTime(),
                };
            }

            ClearUploadFiles(pki.PkiDirectory);
            await settings.SetAsync(PfxPasswordKey, string.Empty, actorLogin, actorRole, cancellationToken)
                .ConfigureAwait(false);
            await settings.SetAsync(MetaKey, JsonSerializer.Serialize(meta), actorLogin, actorRole, cancellationToken)
                .ConfigureAwait(false);
            provider.Replace(target);

            provider.ClearUploadNotApplied();
            RefreshActiveWarning(provider.Current);

            var afterRu = string.IsNullOrWhiteSpace(revertAfterExtra)
                ? provider.Current.SourceDisplayRu
                : provider.Current.SourceDisplayRu + "; " + revertAfterExtra;
            await audit.WriteAsync(
                    actorLogin,
                    AuditActions.PanelCertRevert,
                    provider.Current.Thumbprint,
                    after: TruncateAudit(afterRu),
                    cancellationToken: cancellationToken)
                .ConfigureAwait(false);
        }
        finally
        {
            provider.MutateGate.Release();
        }
    }

    private void RefreshActiveWarning(PanelCertificateInfo info)
    {
        if (info.DaysUntilExpiry < 0)
        {
            _activeWarningRu =
                $"Срок действия действующего сертификата истёк ({info.NotAfter:dd.MM.yyyy}).";
        }
        else if (info.DaysUntilExpiry < 30)
        {
            _activeWarningRu = "До окончания срока меньше 30 дней.";
        }
        else
        {
            _activeWarningRu = null;
        }
    }

    private static void RemoveLegacyPemUploads(string pkiDir)
    {
        foreach (var name in new[]
                 {
                     PanelCertificateMaterial.UploadedCertPemFileName,
                     PanelCertificateMaterial.UploadedKeyPemFileName,
                 })
        {
            var path = Path.Combine(pkiDir, name);
            if (File.Exists(path))
            {
                try { File.Delete(path); } catch { /* best-effort */ }
            }
        }
    }

    private static void ClearUploadFiles(string pkiDir)
    {
        foreach (var name in new[]
                 {
                     PanelCertificateMaterial.UploadedPfxFileName,
                     PanelCertificateMaterial.UploadedCertPemFileName,
                     PanelCertificateMaterial.UploadedKeyPemFileName,
                 })
        {
            var path = Path.Combine(pkiDir, name);
            if (File.Exists(path))
            {
                try { File.Delete(path); } catch { /* best-effort */ }
            }
        }
    }

    /// <summary>
    /// Загрузка сертификата установки. Ошибка → null + текст (старт не валим).
    /// </summary>
    private static PanelCertificateInfo? TryLoadInstall(MkFwOptions opts, out string? errorRu)
    {
        errorRu = null;
        if (string.IsNullOrWhiteSpace(opts.PanelCertificatePath))
        {
            return null;
        }

        if (string.IsNullOrWhiteSpace(opts.PanelCertificateKeyPath))
        {
            errorRu = "задан путь к сертификату установки, но не задан путь к ключу";
            return null;
        }

        try
        {
            var loaded = PanelCertificateLoader.Load(opts.PanelCertificatePath, opts.PanelCertificateKeyPath);
            return new PanelCertificateInfo
            {
                Certificate = loaded.Certificate,
                Chain = loaded.Chain,
                Source = PanelCertSource.Install,
            };
        }
        catch (Exception ex)
        {
            errorRu = ex.Message;
            return null;
        }
    }

    private static string TruncateAudit(string text) =>
        text.Length <= 500 ? text : text[..500];

    private sealed class PanelCertMeta
    {
        public string Source { get; set; } = "";
        public string Format { get; set; } = "";
        public string Thumbprint { get; set; } = "";
        public string Subject { get; set; } = "";
        public DateTime NotAfterUtc { get; set; }
        public string? UploadedBy { get; set; }
        public DateTimeOffset? UploadedAtUtc { get; set; }
    }
}
