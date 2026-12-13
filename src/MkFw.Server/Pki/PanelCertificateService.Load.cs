using System.Security.Cryptography;
using System.Text.Json;
using MkFw.Server.Audit;

namespace MkFw.Server.Pki;

public sealed partial class PanelCertificateService
{
    public async Task LoadStoredAsync(CancellationToken cancellationToken = default)
    {
        provider.ClearUploadNotApplied();

        var metaRaw = await settings.GetStringAsync(MetaKey, cancellationToken).ConfigureAwait(false);
        PanelCertMeta? meta = null;
        if (!string.IsNullOrWhiteSpace(metaRaw))
        {
            try
            {
                meta = JsonSerializer.Deserialize<PanelCertMeta>(metaRaw);
            }
            catch (Exception ex)
            {
                logger.LogWarning(ex, "Метаданные сертификата панели повреждены");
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
                    if (loaded.DaysUntilExpiry < 0)
                    {
                        var expiredMsg =
                            $"Загруженный сертификат истёк ({loaded.NotAfter:dd.MM.yyyy}) — предупреждение при старте.";
                        logger.LogWarning("{Message}", expiredMsg);
                        _activeWarningRu =
                            $"Срок действия загруженного сертификата истёк ({loaded.NotAfter:dd.MM.yyyy}).";
                        await WriteSystemRejectIfChangedAsync(expiredMsg, loaded.Thumbprint, cancellationToken)
                            .ConfigureAwait(false);
                    }

                    provider.Replace(loaded);
                    RefreshInstallAvailabilityFlag();
                    RefreshActiveWarning(provider.Current);
                    return;
                }

                await FailUploadedAsync(
                        "файлы загруженного сертификата отсутствуют",
                        meta.Thumbprint,
                        cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                var reason = DescribeLoadFailure(ex);
                logger.LogWarning(ex, "Загруженный сертификат панели не применён при старте: {Reason}", reason);
                await FailUploadedAsync(reason, meta.Thumbprint, cancellationToken).ConfigureAwait(false);
            }
        }

        await FallBackToInstallOrBuiltinAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Обновить флаг «install доступен» без подмены текущего сертификата (для кнопки «Вернуть…»).
    /// </summary>
    private void RefreshInstallAvailabilityFlag()
    {
        if (string.IsNullOrWhiteSpace(options.Value.PanelCertificatePath))
        {
            provider.ClearInstallNotLoaded();
            return;
        }

        var install = TryLoadInstall(options.Value, out var installError);
        if (install is not null)
        {
            try
            {
                install.Certificate.Dispose();
            }
            catch
            {
                // probe only
            }

            provider.ClearInstallNotLoaded();
            return;
        }

        if (!string.IsNullOrWhiteSpace(installError))
        {
            provider.SetInstallNotLoaded(installError);
        }
    }

    private async Task FailUploadedAsync(string reason, string? thumbprint, CancellationToken cancellationToken)
    {
        var message = "загруженный сертификат не применён при старте: " + reason;
        provider.SetUploadNotApplied(message);
        await WriteSystemRejectIfChangedAsync(message, thumbprint, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// system reject только при смене причины (истёкший / повреждённый — не дублировать на каждом старте).
    /// </summary>
    private async Task WriteSystemRejectIfChangedAsync(
        string reasonRu,
        string? thumbprint,
        CancellationToken cancellationToken)
    {
        var truncated = TruncateAudit(reasonRu);
        if (string.Equals(provider.LastSystemRejectReasonRu, truncated, StringComparison.Ordinal))
        {
            return;
        }

        // После рестарта процесса — сверка с журналом (не только последняя чужая запись).
        var recent = await audit.QueryAsync(
                new AuditQuery
                {
                    Actor = "system",
                    Action = AuditActions.PanelCertReject,
                    Target = thumbprint,
                    PageSize = 20,
                },
                cancellationToken)
            .ConfigureAwait(false);

        if (recent.Items.Any(e => string.Equals(e.After, truncated, StringComparison.Ordinal)))
        {
            provider.RememberSystemReject(truncated);
            return;
        }

        await WriteRejectAsync("system", reasonRu, thumbprint, cancellationToken).ConfigureAwait(false);
        provider.RememberSystemReject(truncated);
    }

    private async Task FallBackToInstallOrBuiltinAsync(CancellationToken cancellationToken)
    {
        var install = TryLoadInstall(options.Value, out var installError);
        if (install is not null)
        {
            provider.ClearInstallNotLoaded();
            provider.Replace(install);
            RefreshActiveWarning(provider.Current);
            return;
        }

        if (!string.IsNullOrWhiteSpace(installError))
        {
            provider.SetInstallNotLoaded(installError);
            var msg = "сертификат установки не загружен при старте: " + installError;
            logger.LogWarning("{Message}", msg);
            await WriteSystemRejectIfChangedAsync(msg, thumbprint: null, cancellationToken)
                .ConfigureAwait(false);
        }
        else
        {
            provider.ClearInstallNotLoaded();
        }

        provider.Replace(new PanelCertificateInfo
        {
            Certificate = pki.ServerCertificate,
            Source = PanelCertSource.Builtin,
        });
        RefreshActiveWarning(provider.Current);
    }

    private async Task<PanelCertificateInfo?> LoadUploadedFromDiskAsync(
        PanelCertMeta meta,
        CancellationToken cancellationToken)
    {
        var pkiDir = pki.PkiDirectory;
        var pfxPath = Path.Combine(pkiDir, PanelCertificateMaterial.UploadedPfxFileName);
        var certPath = Path.Combine(pkiDir, PanelCertificateMaterial.UploadedCertPemFileName);
        var keyPath = Path.Combine(pkiDir, PanelCertificateMaterial.UploadedKeyPemFileName);

        if (string.Equals(meta.Format, "pfx", StringComparison.OrdinalIgnoreCase) && File.Exists(pfxPath)
            || File.Exists(pfxPath) && !File.Exists(certPath))
        {
            if (!File.Exists(pfxPath))
            {
                return null;
            }

            var rawPassword = await settings.GetStringAsync(PfxPasswordKey, cancellationToken).ConfigureAwait(false);
            string? password;
            if (string.IsNullOrEmpty(rawPassword))
            {
                password = null;
            }
            else
            {
                password = secrets.Unprotect(rawPassword);
                if (password is null)
                {
                    throw new InvalidOperationException(
                        "не удалось расшифровать пароль PFX (ключ Data Protection потерян или сменён)");
                }
            }

            byte[] bytes;
            try
            {
                bytes = await File.ReadAllBytesAsync(pfxPath, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                throw new InvalidOperationException("повреждён или недоступен файл PFX", ex);
            }

            if (bytes.Length < 4 || bytes[0] == 0 && bytes[1] == 0)
            {
                throw new InvalidOperationException("повреждён файл PFX");
            }

            try
            {
                var (cert, chain) = PanelCertificateMaterial.LoadPfx(bytes, password, durable: true);
                return new PanelCertificateInfo
                {
                    Certificate = cert,
                    Chain = chain,
                    Source = PanelCertSource.Uploaded,
                    UploadedBy = meta.UploadedBy,
                    UploadedAt = meta.UploadedAtUtc,
                };
            }
            catch (InvalidOperationException ex)
            {
                throw new InvalidOperationException("не удалось открыть PFX: " + ex.Message, ex);
            }
        }

        if (File.Exists(certPath) && File.Exists(keyPath))
        {
            try
            {
                var certPem = await File.ReadAllTextAsync(certPath, cancellationToken).ConfigureAwait(false);
                var keyPem = await File.ReadAllTextAsync(keyPath, cancellationToken).ConfigureAwait(false);
                // Legacy PEM: ключ мог быть открытым; если защищён DP-обёрткой — снимем.
                if (secrets.LooksProtected(keyPem))
                {
                    keyPem = secrets.Unprotect(keyPem)
                             ?? throw new InvalidOperationException(
                                 "не удалось расшифровать PEM-ключ (ключ Data Protection потерян или сменён)");
                }

                var (cert, chain) = PanelCertificateMaterial.LoadPem(certPem, keyPem, keyPassword: null, durable: true);
                return new PanelCertificateInfo
                {
                    Certificate = cert,
                    Chain = chain,
                    Source = PanelCertSource.Uploaded,
                    UploadedBy = meta.UploadedBy,
                    UploadedAt = meta.UploadedAtUtc,
                };
            }
            catch (InvalidOperationException)
            {
                throw;
            }
            catch (CryptographicException ex)
            {
                throw new InvalidOperationException(
                    "не удалось расшифровать PEM-ключ (ключ Data Protection потерян или сменён)", ex);
            }
            catch (Exception ex)
            {
                throw new InvalidOperationException("повреждены файлы PEM загруженного сертификата", ex);
            }
        }

        return null;
    }

    private static string DescribeLoadFailure(Exception ex)
    {
        if (ex is InvalidOperationException ioe && !string.IsNullOrWhiteSpace(ioe.Message))
        {
            return ioe.Message;
        }

        return ex.GetType().Name + ": " + ex.Message;
    }
}
