using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using MkFw.MsiPatch;
using MkFw.Server.Audit;
using MkFw.Server.Auth;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;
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
    ILogger<AgentEnrollPackageService> logger)
{
    public async Task<(byte[] Bytes, string FileName)> BuildAsync(
        Guid tokenId,
        EnrollPackageFormat format,
        string? panelHost,
        int agentPort,
        string actorLogin,
        UserRole actorRole,
        CancellationToken cancellationToken = default)
    {
        if (actorRole != UserRole.Admin)
        {
            throw new UnauthorizedAccessException("Скачивание пакета с токеном — только администратор.");
        }

        var token = await db.EnrollTokens.AsNoTracking()
            .FirstOrDefaultAsync(t => t.Id == tokenId, cancellationToken)
            .ConfigureAwait(false);
        if (token is null)
        {
            throw new InvalidOperationException("Токен не найден.");
        }

        var raw = protector.Unprotect(token.TokenProtected);
        if (raw is null)
        {
            throw new InvalidOperationException("Для этого токена нельзя собрать пакет. Создайте новый токен.");
        }

        var address = await hostAdmin.ResolvePublicAgentAddressAsync(panelHost, agentPort).ConfigureAwait(false);
        var fp = hostAdmin.GetCaFingerprint();
        var version = AgentInstallScripts.ProductVersion();
        var slug = MsiPropertyPatcher.SanitizeTokenSlug(token.Name);

        byte[] bytes;
        string fileName;
        switch (format)
        {
            case EnrollPackageFormat.Msi:
                fileName = $"mkfw-agent-{version}-{slug}-x64.msi";
                bytes = BuildMsi(address, fp, raw, version);
                break;
            case EnrollPackageFormat.Rpm:
                fileName = $"mkfw-agent-{version}-{slug}.x86_64.rpm";
                bytes = await BuildLinuxAsync(address, fp, raw, version, format, cancellationToken).ConfigureAwait(false);
                break;
            case EnrollPackageFormat.Deb:
                fileName = $"mkfw-agent_{version}_{slug}_amd64.deb";
                bytes = await BuildLinuxAsync(address, fp, raw, version, format, cancellationToken).ConfigureAwait(false);
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(format));
        }

        await audit.WriteAsync(
                actorLogin,
                AuditActions.AgentPackageDownload,
                token.Id.ToString("D"),
                after: $"{format}; name={token.Name}; file={fileName}",
                cancellationToken: cancellationToken)
            .ConfigureAwait(false);

        return (bytes, fileName);
    }

    public static string Sha256Hex(byte[] data)
    {
        var hash = SHA256.HashData(data);
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    private byte[] BuildMsi(string address, string fp, string token, string version)
    {
        var templatePath = Path.Combine(AgentInstallScripts.PackagesRoot(), AgentInstallScripts.MsiFileName(version));
        if (!File.Exists(templatePath))
        {
            throw new InvalidOperationException("Шаблон MSI не найден на сервере. Выполните publish.");
        }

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
            });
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

        var work = Path.Combine(Path.GetTempPath(), "mkfw-enroll-pkg-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(work);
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

            var yamlPath = Path.Combine(work, "nfpm.yaml");
            await WriteEnrollNfpmYamlAsync(yamlPath, agentBin, enrollJson, version, cancellationToken)
                .ConfigureAwait(false);

            var pkg = format switch
            {
                EnrollPackageFormat.Rpm => Path.Combine(work, "out.rpm"),
                EnrollPackageFormat.Deb => Path.Combine(work, "out.deb"),
                _ => throw new ArgumentOutOfRangeException(nameof(format)),
            };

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

    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    private static async Task WriteEnrollNfpmYamlAsync(
        string yamlPath,
        string agentBin,
        string enrollJson,
        string version,
        CancellationToken cancellationToken)
    {
        var repoRoot = FindRepoRoot();
        var linuxDir = Path.Combine(repoRoot, "installer", "linux");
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
    }

    private static string? ResolveNfpmPath()
    {
        var candidates = new[]
        {
            Path.Combine(AppContext.BaseDirectory, "tools", "nfpm"),
            Path.Combine(AppContext.BaseDirectory, "tools", "nfpm.exe"),
            Path.Combine(Directory.GetCurrentDirectory(), "tools", "nfpm"),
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
        p.Start();
        var stderr = await p.StandardError.ReadToEndAsync(cancellationToken).ConfigureAwait(false);
        await p.WaitForExitAsync(cancellationToken).ConfigureAwait(false);
        if (p.ExitCode != 0)
        {
            logger.LogWarning("nFPM exit {Code}: {Err}", p.ExitCode, stderr);
            throw new InvalidOperationException("Не удалось собрать Linux-пакет (nFPM).");
        }
    }

    private static string FindRepoRoot()
    {
        if (File.Exists(Path.Combine(AppContext.BaseDirectory, "installer", "linux", "nfpm-enroll.yaml")))
        {
            return AppContext.BaseDirectory;
        }

        var dir = AppContext.BaseDirectory;
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir, "MkFw.sln"))
                || File.Exists(Path.Combine(dir, "installer", "linux", "nfpm-enroll.yaml")))
            {
                return dir;
            }

            dir = Directory.GetParent(dir)?.FullName;
        }

        return Directory.GetCurrentDirectory();
    }
}