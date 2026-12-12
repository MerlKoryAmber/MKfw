using System.Net.Security;
using System.Security.Cryptography;
using MkFw.Agent.Configuration;

namespace MkFw.Agent;

/// <summary>
/// Загрузка CA по отпечатку: один раз без проверки TLS, дальше только сохранённый PEM.
/// HTTP подменяется в тестах через <see cref="ICaDownloader"/>.
/// </summary>
public static partial class CaBootstrap
{
    public static string ResolveCaPath(AgentOptions opts, string dataDir)
    {
        if (!string.IsNullOrWhiteSpace(opts.TrustCaPath))
        {
            return opts.TrustCaPath.Trim();
        }

        return AgentPaths.CaPath(dataDir);
    }

    public static async Task EnsureCaAsync(
        AgentOptions opts,
        string dataDir,
        ICaDownloader downloader,
        ILogger logger,
        CancellationToken ct)
    {
        var caPath = ResolveCaPath(opts, dataDir);
        opts.TrustCaPath = caPath;

        if (File.Exists(caPath))
        {
            VerifyExistingCa(opts, caPath);
            return;
        }

        var expected = NormalizeFingerprint(opts.CaFingerprintSha256)
            ?? throw new InvalidOperationException(
                "Нет ca.pem и не задан MkFwAgent:CaFingerprintSha256 — укажите отпечаток CA.");

        while (!ct.IsCancellationRequested)
        {
            byte[] bytes;
            try
            {
                bytes = await downloader.DownloadCaAsync(opts.ServerUrl, ct).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                logger.LogWarning(ex, "Не удалось скачать CA; повтор через 15 с.");
                await Task.Delay(TimeSpan.FromSeconds(15), ct).ConfigureAwait(false);
                continue;
            }

            var actual = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
            if (!string.Equals(actual, expected, StringComparison.Ordinal))
            {
                logger.LogError(
                    "Отпечаток CA не совпал (ожидалось {Expected}, получено {Actual}); файл не сохранён. Повтор через 15 с.",
                    expected,
                    actual);
                await Task.Delay(TimeSpan.FromSeconds(15), ct).ConfigureAwait(false);
                continue;
            }

            Directory.CreateDirectory(dataDir);
            var tmp = caPath + ".tmp";
            await File.WriteAllBytesAsync(tmp, bytes, ct).ConfigureAwait(false);
            AgentIdentity.RestrictFile(tmp);
            File.Move(tmp, caPath, overwrite: true);
            AgentIdentity.RestrictFile(caPath);
            logger.LogInformation("CA сохранён в {Path} (отпечаток совпал).", caPath);
            return;
        }
    }

    /// <summary>Однократная попытка без цикла повторов — для тестов и configure (не ждёт сеть).</summary>
    public static async Task<CaFetchResult> TryFetchAndSaveAsync(
        string serverUrl,
        string expectedFingerprintHex,
        string caPath,
        ICaDownloader downloader,
        CancellationToken ct)
    {
        var expected = NormalizeFingerprint(expectedFingerprintHex)
            ?? throw new ArgumentException("Отпечаток CA: ожидается 64 hex-символа.");

        var bytes = await downloader.DownloadCaAsync(serverUrl, ct).ConfigureAwait(false);
        var actual = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
        if (!string.Equals(actual, expected, StringComparison.Ordinal))
        {
            return new CaFetchResult(false, actual, Saved: false);
        }

        var dir = Path.GetDirectoryName(caPath);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        var tmp = caPath + ".tmp";
        await File.WriteAllBytesAsync(tmp, bytes, ct).ConfigureAwait(false);
        AgentIdentity.RestrictFile(tmp);
        File.Move(tmp, caPath, overwrite: true);
        AgentIdentity.RestrictFile(caPath);
        return new CaFetchResult(true, actual, Saved: true);
    }

    public static string? NormalizeFingerprint(string? hex)
    {
        if (string.IsNullOrWhiteSpace(hex))
        {
            return null;
        }

        var value = hex.Trim().ToLowerInvariant();
        return FingerprintRegex().IsMatch(value) ? value : null;
    }

    public static bool IsValidFingerprint(string? hex) => NormalizeFingerprint(hex) is not null;

    private static void VerifyExistingCa(AgentOptions opts, string caPath)
    {
        var expected = NormalizeFingerprint(opts.CaFingerprintSha256);
        if (expected is null)
        {
            return;
        }

        var actual = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(caPath))).ToLowerInvariant();
        if (!string.Equals(actual, expected, StringComparison.Ordinal))
        {
            throw new InvalidOperationException(
                $"Отпечаток CA не совпал: ожидалось {expected}, файл даёт {actual}.");
        }
    }

    [System.Text.RegularExpressions.GeneratedRegex("^[0-9a-f]{64}$")]
    private static partial System.Text.RegularExpressions.Regex FingerprintRegex();
}

public readonly record struct CaFetchResult(bool Matched, string ActualFingerprint, bool Saved);

public interface ICaDownloader
{
    Task<byte[]> DownloadCaAsync(string serverUrl, CancellationToken ct);
}

/// <summary>GET /api/agent/ca без проверки TLS сертификата сервера (только для первичной загрузки).</summary>
public sealed class HttpCaDownloader : ICaDownloader
{
    public async Task<byte[]> DownloadCaAsync(string serverUrl, CancellationToken ct)
    {
        var baseUrl = serverUrl.Trim().TrimEnd('/');
        if (!baseUrl.StartsWith("https://", StringComparison.OrdinalIgnoreCase)
            && !baseUrl.StartsWith("http://", StringComparison.OrdinalIgnoreCase))
        {
            baseUrl = "https://" + baseUrl;
        }

        using var handler = new SocketsHttpHandler
        {
            SslOptions =
            {
                RemoteCertificateValidationCallback = static (_, _, _, _) => true,
            },
        };
        using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(60) };
        using var response = await http.GetAsync(baseUrl + "/api/agent/ca", ct).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadAsByteArrayAsync(ct).ConfigureAwait(false);
    }
}
