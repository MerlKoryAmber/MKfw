using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.Extensions.Options;
using MkFw.Server.Audit;
using MkFw.Server.Auth;
using MkFw.Server.Auth.Ad;
using MkFw.Server.Configuration;
using MkFw.Server.Data.Entities;
using MkFw.Server.Settings;
using MkFw.Server.Users;

namespace MkFw.Server.Pki;

public interface IPanelCertificateService
{
    PanelCertificateInfo GetCurrent();

    PanelCertificateValidationResult ValidatePfx(byte[] pfxBytes, string? password, string? panelHostHint);

    PanelCertificateValidationResult ValidatePem(
        string certPem,
        string keyPem,
        string? keyPassword,
        string? panelHostHint);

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

    Task RevertToBuiltinAsync(string actorLogin, UserRole actorRole, CancellationToken cancellationToken = default);

    Task LoadStoredAsync(CancellationToken cancellationToken = default);
}

public sealed class PanelCertificateService(
    PanelCertificateProvider provider,
    PkiBootstrap pki,
    ISettingsService settings,
    ISettingSecretProtector secrets,
    IAuditService audit,
    IOptions<MkFwOptions> options) : IPanelCertificateService
{
    // Ключи — в SettingRegistry (CustomUi), группа «Сертификат панели».
    public static string MetaKey => SettingRegistry.PanelCertMetaKey;
    public static string PfxPasswordKey => SettingRegistry.PanelCertPfxPasswordKey;

    public PanelCertificateInfo GetCurrent() => provider.Current;

    public PanelCertificateValidationResult ValidatePfx(byte[] pfxBytes, string? password, string? panelHostHint)
    {
        try
        {
            var (cert, chain) = PanelCertificateMaterial.LoadPfx(pfxBytes, password);
            var result = PanelCertificateValidator.ValidateLoaded(cert, chain, panelHostHint);
            if (!result.Ok)
            {
                cert.Dispose();
            }

            return result;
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
            var (cert, chain) = PanelCertificateMaterial.LoadPem(certPem, keyPem, keyPassword);
            var result = PanelCertificateValidator.ValidateLoaded(cert, chain, panelHostHint);
            if (!result.Ok)
            {
                cert.Dispose();
            }

            return result;
        }
        catch (InvalidOperationException ex)
        {
            return PanelCertificateValidationResult.Fail(ex.Message);
        }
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
        EnsureAdmin(actorRole);

        if (!validated.Ok || validated.Certificate is null)
        {
            await audit.WriteAsync(
                    actorLogin,
                    AuditActions.PanelCertReject,
                    validated.Certificate?.Thumbprint,
                    after: validated.ErrorRu ?? "отказ проверки",
                    cancellationToken: cancellationToken)
                .ConfigureAwait(false);
            throw new InvalidOperationException(validated.ErrorRu ?? "Сертификат не прошёл проверку.");
        }

        var cert = validated.Certificate;
        var chain = validated.Chain;
        var pkiDir = pki.PkiDirectory;
        Directory.CreateDirectory(pkiDir);

        ClearUploadFiles(pkiDir);

        if (isPfx)
        {
            ArgumentNullException.ThrowIfNull(pfxBytes);
            var pfxPath = Path.Combine(pkiDir, PanelCertificateMaterial.UploadedPfxFileName);
            await File.WriteAllBytesAsync(pfxPath, pfxBytes, cancellationToken).ConfigureAwait(false);
            PanelCertificateMaterial.RestrictFilePermissions(pfxPath);
            await settings.SetAsync(PfxPasswordKey, pfxPassword ?? string.Empty, actorLogin, actorRole, cancellationToken)
                .ConfigureAwait(false);
        }
        else
        {
            ArgumentException.ThrowIfNullOrEmpty(certPem);
            ArgumentException.ThrowIfNullOrEmpty(keyPem);
            var certPath = Path.Combine(pkiDir, PanelCertificateMaterial.UploadedCertPemFileName);
            var keyPath = Path.Combine(pkiDir, PanelCertificateMaterial.UploadedKeyPemFileName);
            // Сохраняем уже проверенный материал: цепочка + ключ без шифрования (каталог 600).
            var leafPem = PanelCertificateMaterial.ExportLeafChainPem(cert, chain);
            await File.WriteAllTextAsync(certPath, leafPem, cancellationToken).ConfigureAwait(false);
            // Исходный ключ как загружен (может быть encrypted) — для надёжности экспортируем открытый PKCS8 из загруженного cert.
            await File.WriteAllTextAsync(keyPath, ExportPrivateKeyPem(cert), cancellationToken).ConfigureAwait(false);
            PanelCertificateMaterial.RestrictFilePermissions(certPath);
            PanelCertificateMaterial.RestrictFilePermissions(keyPath);
            await settings.SetAsync(PfxPasswordKey, string.Empty, actorLogin, actorRole, cancellationToken)
                .ConfigureAwait(false);
        }

        var uploadedAt = DateTimeOffset.UtcNow;
        var meta = new PanelCertMeta
        {
            Source = nameof(PanelCertSource.Uploaded),
            Format = isPfx ? "pfx" : "pem",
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

        await audit.WriteAsync(
                actorLogin,
                AuditActions.PanelCertUpload,
                cert.Thumbprint,
                after: $"{cert.Subject}; до {cert.NotAfter:dd.MM.yyyy}",
                cancellationToken: cancellationToken)
            .ConfigureAwait(false);
    }

    public async Task RevertToBuiltinAsync(
        string actorLogin,
        UserRole actorRole,
        CancellationToken cancellationToken = default)
    {
        EnsureAdmin(actorRole);

        ClearUploadFiles(pki.PkiDirectory);
        await settings.SetAsync(PfxPasswordKey, string.Empty, actorLogin, actorRole, cancellationToken)
            .ConfigureAwait(false);

        var install = TryLoadInstall(options.Value);
        if (install is not null)
        {
            var metaInstall = new PanelCertMeta
            {
                Source = nameof(PanelCertSource.Install),
                Format = "pem",
                Thumbprint = install.Certificate.Thumbprint,
                Subject = install.Certificate.Subject,
                NotAfterUtc = install.Certificate.NotAfter.ToUniversalTime(),
            };
            await settings.SetAsync(MetaKey, JsonSerializer.Serialize(metaInstall), actorLogin, actorRole, cancellationToken)
                .ConfigureAwait(false);
            provider.Replace(install);
        }
        else
        {
            var meta = new PanelCertMeta
            {
                Source = nameof(PanelCertSource.Builtin),
                Format = "",
                Thumbprint = pki.ServerCertificate.Thumbprint,
                Subject = pki.ServerCertificate.Subject,
                NotAfterUtc = pki.ServerCertificate.NotAfter.ToUniversalTime(),
            };
            await settings.SetAsync(MetaKey, JsonSerializer.Serialize(meta), actorLogin, actorRole, cancellationToken)
                .ConfigureAwait(false);
            provider.Replace(new PanelCertificateInfo
            {
                Certificate = pki.ServerCertificate,
                Source = PanelCertSource.Builtin,
            });
        }

        await audit.WriteAsync(
                actorLogin,
                AuditActions.PanelCertRevert,
                provider.Current.Thumbprint,
                after: provider.Current.SourceDisplayRu,
                cancellationToken: cancellationToken)
            .ConfigureAwait(false);
    }

    public async Task LoadStoredAsync(CancellationToken cancellationToken = default)
    {
        // Приоритет: загруженный в панели > заданный при установке > встроенный.
        var metaRaw = await settings.GetStringAsync(MetaKey, cancellationToken).ConfigureAwait(false);
        PanelCertMeta? meta = null;
        if (!string.IsNullOrWhiteSpace(metaRaw))
        {
            try
            {
                meta = JsonSerializer.Deserialize<PanelCertMeta>(metaRaw);
            }
            catch
            {
                meta = null;
            }
        }

        if (meta is not null
            && string.Equals(meta.Source, nameof(PanelCertSource.Uploaded), StringComparison.OrdinalIgnoreCase))
        {
            try
            {
                var loaded = await LoadUploadedFromDiskAsync(meta, cancellationToken).ConfigureAwait(false);
                if (loaded is not null)
                {
                    provider.Replace(loaded);
                    return;
                }
            }
            catch
            {
                // падаем на install/builtin
            }
        }

        var install = TryLoadInstall(options.Value);
        if (install is not null)
        {
            provider.Replace(install);
            return;
        }

        provider.Replace(new PanelCertificateInfo
        {
            Certificate = pki.ServerCertificate,
            Source = PanelCertSource.Builtin,
        });
    }

    private async Task<PanelCertificateInfo?> LoadUploadedFromDiskAsync(
        PanelCertMeta meta,
        CancellationToken cancellationToken)
    {
        var pkiDir = pki.PkiDirectory;
        var pfxPath = Path.Combine(pkiDir, PanelCertificateMaterial.UploadedPfxFileName);
        var certPath = Path.Combine(pkiDir, PanelCertificateMaterial.UploadedCertPemFileName);
        var keyPath = Path.Combine(pkiDir, PanelCertificateMaterial.UploadedKeyPemFileName);

        if (string.Equals(meta.Format, "pfx", StringComparison.OrdinalIgnoreCase) && File.Exists(pfxPath))
        {
            var rawPassword = await settings.GetStringAsync(PfxPasswordKey, cancellationToken).ConfigureAwait(false);
            var password = string.IsNullOrEmpty(rawPassword) ? null : secrets.Unprotect(rawPassword);
            var bytes = await File.ReadAllBytesAsync(pfxPath, cancellationToken).ConfigureAwait(false);
            var (cert, chain) = PanelCertificateMaterial.LoadPfx(bytes, password);
            return new PanelCertificateInfo
            {
                Certificate = cert,
                Chain = chain,
                Source = PanelCertSource.Uploaded,
                UploadedBy = meta.UploadedBy,
                UploadedAt = meta.UploadedAtUtc,
            };
        }

        if (File.Exists(certPath) && File.Exists(keyPath))
        {
            var certPem = await File.ReadAllTextAsync(certPath, cancellationToken).ConfigureAwait(false);
            var keyPem = await File.ReadAllTextAsync(keyPath, cancellationToken).ConfigureAwait(false);
            var (cert, chain) = PanelCertificateMaterial.LoadPem(certPem, keyPem, keyPassword: null);
            return new PanelCertificateInfo
            {
                Certificate = cert,
                Chain = chain,
                Source = PanelCertSource.Uploaded,
                UploadedBy = meta.UploadedBy,
                UploadedAt = meta.UploadedAtUtc,
            };
        }

        return null;
    }

    private static PanelCertificateInfo? TryLoadInstall(MkFwOptions opts)
    {
        if (string.IsNullOrWhiteSpace(opts.PanelCertificatePath))
        {
            return null;
        }

        var keyPath = opts.PanelCertificateKeyPath
            ?? throw new InvalidOperationException(
                "Задан MkFw:PanelCertificatePath, но не задан MkFw:PanelCertificateKeyPath.");
        var loaded = PanelCertificateLoader.Load(opts.PanelCertificatePath, keyPath);
        return new PanelCertificateInfo
        {
            Certificate = loaded.Certificate,
            Chain = loaded.Chain,
            Source = PanelCertSource.Install,
        };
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
                try
                {
                    File.Delete(path);
                }
                catch
                {
                    // best-effort
                }
            }
        }
    }

    private static void EnsureAdmin(UserRole actorRole)
    {
        if (!PanelPermissions.Has(actorRole, PanelPermissions.SettingsEdit))
        {
            throw new PanelAccessException(PanelPermissions.HintForMissing(PanelPermissions.SettingsEdit));
        }
    }

    private static string ExportPrivateKeyPem(X509Certificate2 certificate)
    {
        using var rsa = certificate.GetRSAPrivateKey();
        if (rsa is not null)
        {
            return rsa.ExportPkcs8PrivateKeyPem();
        }

        using var ec = certificate.GetECDsaPrivateKey();
        if (ec is not null)
        {
            return ec.ExportPkcs8PrivateKeyPem();
        }

        throw new InvalidOperationException("Не удалось экспортировать закрытый ключ.");
    }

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
