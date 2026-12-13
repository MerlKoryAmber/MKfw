using System.ComponentModel;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using MkFw.MsiPatch;
using MkFw.Server.Audit;
using MkFw.Server.Auth;
using MkFw.Server.Configuration;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;
using MkFw.Server.IO;
using MkFw.Server.Settings;
using MkFw.Server.Users;

namespace MkFw.Server.Agents;

public enum EnrollPackageFormat
{
    Msi,
    Rpm,
    Deb,
}

public sealed class AgentEnrollPackageService(
    MkFwDbContext db,
    IAuditService audit,
    IEnrollTokenProtector protector,
    HostAdminService hostAdmin,
    ISettingsService settings,
    IOptions<MkFwOptions> options,
    ILogger<AgentEnrollPackageService> logger)
{
    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    public async Task<(byte[] Bytes, string FileName)> GetAsync(
        Guid tokenId,
        EnrollPackageFormat format,
        int agentPort,
        string actorLogin,
        UserRole actorRole,
        bool auditDownload,
        CancellationToken cancellationToken = default)
    {
        await ActorGuard.RequireAdminAsync(db, actorLogin, actorRole, cancellationToken)
            .ConfigureAwait(false);

        var token = await db.EnrollTokens.AsNoTracking()
            .FirstOrDefaultAsync(t => t.Id == tokenId, cancellationToken)
            .ConfigureAwait(false);
        if (token is null)
        {
            throw new InvalidOperationException("Токен не найден.");
        }

        var now = DateTimeOffset.UtcNow;
        if (!EnrollTokenRules.IsValid(token, now))
        {
            throw new InvalidOperationException("Токен недействителен (отозван, истёк или исчерпан).");
        }

        var raw = protector.Unprotect(token.TokenProtected);
        if (raw is null)
        {
            throw new InvalidOperationException("Для этого токена нельзя собрать пакет. Создайте новый токен.");
        }

        var address = await hostAdmin.ResolvePublicAgentAddressAsync(null, agentPort, cancellationToken)
            .ConfigureAwait(false);
        var fp = hostAdmin.GetCaFingerprint();
        var version = AgentInstallScripts.ProductVersion();
        var slug = MsiPropertyPatcher.SanitizeTokenSlug(token.Name);
        var fileName = format switch
        {
            EnrollPackageFormat.Msi => $"mkfw-agent-{version}-{slug}-x64.msi",
            EnrollPackageFormat.Rpm => $"mkfw-agent-{version}-{slug}.x86_64.rpm",
            EnrollPackageFormat.Deb => $"mkfw-agent_{version}_{slug}_amd64.deb",
            _ => throw new ArgumentOutOfRangeException(nameof(format)),
        };

        var ttlMin = await settings
            .GetIntAsync(SettingRegistry.AgentPackageCacheMinutesKey, cancellationToken)
            .ConfigureAwait(false);
        var bytes = await GetOrBuildCachedAsync(
                token.Id, format, version, address, fp, raw, ttlMin, cancellationToken)
            .ConfigureAwait(false);

        if (auditDownload)
        {
            await audit.WriteAsync(
                    actorLogin,
                    AuditActions.AgentPackageDownload,
                    token.Id.ToString("D"),
                    after: $"{format}; name={token.Name}; file={fileName}",
                    cancellationToken: cancellationToken)
                .ConfigureAwait(false);
        }

        return (bytes, fileName);
    }

    public static string Sha256Hex(byte[] data) =>
        Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();

    private async Task<byte[]> GetOrBuildCachedAsync(
        Guid tokenId,
        EnrollPackageFormat format,
        string version,
        string address,
        string fp,
        string raw,
        int ttlMinutes,
        CancellationToken cancellationToken)
    {
        var cacheDir = EnrollPackageCache.DirectoryPath(options.Value.DataDir);
        UnixFilePerms.Dir700(cacheDir);
        var key = EnrollPackageCache.FileKey(tokenId, format, version, address, fp);
        EnrollPackageCache.Prune(cacheDir, tokenId, format, key, ttlMinutes);
        var cacheFile = EnrollPackageCache.CacheFile(cacheDir, key);
        var cached = await EnrollPackageCache.TryReadFreshAsync(cacheFile, ttlMinutes, cancellationToken)
            .ConfigureAwait(false);
        if (cached is not null)
        {
            return cached;
        }

        byte[] bytes;
        try
        {
            switch (format)
            {
                case EnrollPackageFormat.Msi:
                    bytes = BuildMsi(address, fp, raw);
                    break;
                case EnrollPackageFormat.Rpm:
                case EnrollPackageFormat.Deb:
                    bytes = await BuildLinuxAsync(address, fp, raw, version, format, cancellationToken)
                        .ConfigureAwait(false);
                    break;
                default:
                    throw new ArgumentOutOfRangeException(nameof(format));
            }
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "Сборка пакета enroll {Format} токен {TokenId}", format, tokenId);
            throw;
        }

        var tmp = EnrollPackageCache.UniqueTempPath(cacheDir, key);
        await EnrollPackageCache.WriteAtomicallyAsync(cacheFile, tmp, bytes, cancellationToken).ConfigureAwait(false);
        return bytes;
    }

    public void PurgeTokenFiles(Guid tokenId) =>
        EnrollPackageCache.PurgeToken(options.Value.DataDir, tokenId);

    private byte[] BuildMsi(string address, string fp, string token)
    {
        var templatePath = Path.Combine(AgentInstallScripts.PackagesRoot(), AgentInstallScripts.MsiFileName());
        if (!File.Exists(templatePath))
        {
            throw new InvalidOperationException("Шаблон MSI не найден на сервере. Выполните publish.");
        }

        var tmpDir = Path.Combine(options.Value.DataDir, "tmp");
        UnixFilePerms.Dir700(tmpDir);
        using var input = File.OpenRead(templatePath);
        using var output = new MemoryStream();
        MsiPropertyPatcher.Patch(
            input,
            output,
            new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["SERVER"] = address,
                ["CA_FINGERPRINT"] = fp,
                ["TOKEN"] = token,
                ["VERSION"] = AgentInstallScripts.ProductVersion(),
            },
            tmpDir);
        return output.ToArray();
    }

    private async Task<byte[]> BuildLinuxAsync(
        string address,
        string fp,
        string token,
        string version,
        EnrollPackageFormat format,
        CancellationToken cancellationToken)
    {
        var nfpm = ResolveNfpmPath();
        if (nfpm is null)
        {
            throw new InvalidOperationException("На сервере нет nFPM (tools/nfpm). Выполните publish.");
        }

        var work = Path.Combine(options.Value.DataDir, "tmp", "enroll-pkg-" + Guid.NewGuid().ToString("N"));
        UnixFilePerms.Dir700(Path.Combine(options.Value.DataDir, "tmp"));
        UnixFilePerms.Dir700(work);
        try
        {
            var agentBin = Path.Combine(AgentInstallScripts.AgentsRoot(), "linux-x64", "mkfw-agent");
            if (!File.Exists(agentBin))
            {
                throw new InvalidOperationException("Бинарник linux-x64 агента не найден.");
            }

            var enrollJson = Path.Combine(work, "enroll.json");
            var enroll = JsonSerializer.Serialize(new
            {
                server = address,
                caFingerprint = fp,
                token,
            });
            await File.WriteAllTextAsync(enrollJson, enroll, Utf8NoBom, cancellationToken).ConfigureAwait(false);
            File.SetLastWriteTimeUtc(enrollJson, new DateTime(2000, 1, 1, 0, 0, 0, DateTimeKind.Utc));
            UnixFilePerms.File600(enrollJson);

            var yamlPath = Path.Combine(work, "nfpm.yaml");
            await WriteEnrollNfpmYamlAsync(yamlPath, agentBin, enrollJson, version, cancellationToken)
                .ConfigureAwait(false);

            var pkg = Path.Combine(work, format == EnrollPackageFormat.Rpm ? "out.rpm" : "out.deb");
            var pack = format == EnrollPackageFormat.Rpm ? "rpm" : "deb";
            await RunNfpmAsync(nfpm, $"package -f \"{yamlPath}\" -p {pack} -t \"{pkg}\"", cancellationToken)
                .ConfigureAwait(false);

            return await File.ReadAllBytesAsync(pkg, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            try
            {
                Directory.Delete(work, recursive: true);
            }
            catch
            {
                // temp
            }
        }
    }

    private static async Task WriteEnrollNfpmYamlAsync(
        string yamlPath,
        string agentBin,
        string enrollJson,
        string version,
        CancellationToken cancellationToken)
    {
        var linuxDir = Path.Combine(FindInstallerRoot(), "installer", "linux");
        var service = Path.Combine(linuxDir, "mkfw-agent.service");
        var defaultCfg = Path.Combine(linuxDir, "agent.json.default");
        var scriptsDir = Path.Combine(linuxDir, "scripts");
        var templatePath = Path.Combine(linuxDir, "nfpm-enroll.yaml");
        if (!File.Exists(templatePath))
        {
            throw new InvalidOperationException("Не найден installer/linux/nfpm-enroll.yaml");
        }

        var template = await File.ReadAllTextAsync(templatePath, cancellationToken).ConfigureAwait(false);
        var rendered = template
            .Replace("${VERSION}", version, StringComparison.Ordinal)
            .Replace("${AGENT_BIN}", agentBin.Replace('\\', '/'), StringComparison.Ordinal)
            .Replace("${ENROLL_JSON}", enrollJson.Replace('\\', '/'), StringComparison.Ordinal)
            .Replace("${SERVICE_UNIT}", service.Replace('\\', '/'), StringComparison.Ordinal)
            .Replace("${SCRIPTS_DIR}", scriptsDir.Replace('\\', '/'), StringComparison.Ordinal)
            .Replace("${DEFAULT_CONFIG}", defaultCfg.Replace('\\', '/'), StringComparison.Ordinal);

        await File.WriteAllTextAsync(yamlPath, rendered, Utf8NoBom, cancellationToken).ConfigureAwait(false);
        UnixFilePerms.File600(yamlPath);
    }

    private static string? ResolveNfpmPath()
    {
        var candidates = new[]
        {
            Path.Combine(AppContext.BaseDirectory, "tools", "nfpm"),
            Path.Combine(AppContext.BaseDirectory, "tools", "nfpm.exe"),
        };
        return candidates.FirstOrDefault(File.Exists);
    }

    private async Task RunNfpmAsync(string file, string args, CancellationToken cancellationToken)
    {
        using var p = new Process
        {
            StartInfo = new ProcessStartInfo
            {
                FileName = file,
                Arguments = args,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
            },
        };
        p.StartInfo.Environment["SOURCE_DATE_EPOCH"] = "946684800";
        try
        {
            p.Start();
        }
        catch (Win32Exception ex)
        {
            logger.LogWarning(ex, "nFPM start");
            throw new InvalidOperationException(
                $"Не удалось запустить nFPM ({file}). Проверьте права на выполнение (chmod 755). {ex.Message}");
        }

        var stdoutTask = p.StandardOutput.ReadToEndAsync(cancellationToken);
        var stderrTask = p.StandardError.ReadToEndAsync(cancellationToken);
        await p.WaitForExitAsync(cancellationToken).ConfigureAwait(false);
        var stderr = await stderrTask.ConfigureAwait(false);
        _ = await stdoutTask.ConfigureAwait(false);
        if (p.ExitCode != 0)
        {
            logger.LogWarning("nFPM exit {Code}: {Err}", p.ExitCode, stderr);
            throw new InvalidOperationException("Не удалось собрать Linux-пакет (nFPM). " + Truncate(stderr));
        }
    }

    private static string Truncate(string s) =>
        string.IsNullOrWhiteSpace(s) ? "" : (s.Length <= 400 ? s.Trim() : s.Trim()[..400]);

    private static string FindInstallerRoot()
    {
        var root = AppContext.BaseDirectory;
        if (File.Exists(Path.Combine(root, "installer", "linux", "nfpm-enroll.yaml")))
        {
            return root;
        }

        throw new InvalidOperationException(
            "Не найден installer/linux/nfpm-enroll.yaml в каталоге сервера (AppContext.BaseDirectory).");
    }
}
