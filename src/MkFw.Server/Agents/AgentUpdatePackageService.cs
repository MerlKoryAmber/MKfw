using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using MkFw.Contracts.Agent;

namespace MkFw.Server.Agents;

/// <summary>
/// Раздача пакетов агента по версии/формату из текущего и прежних релизов
/// (родитель BaseDirectory = /opt/mkfw/releases; в dev — только текущая версия).
/// </summary>
public sealed partial class AgentUpdatePackageService
{
    private readonly ConcurrentDictionary<string, (string Path, string Sha256, long Size)> _cache =
        new(StringComparer.OrdinalIgnoreCase);

    public bool TryResolve(string version, string format, out string fullPath, out string sha256, out long size)
    {
        fullPath = string.Empty;
        sha256 = string.Empty;
        size = 0;

        if (!AgentVersion.IsValid(version) || !AgentVersion.IsPackageFormat(format))
        {
            return false;
        }

        var key = $"{version}|{format}";
        if (_cache.TryGetValue(key, out var hit) && File.Exists(hit.Path))
        {
            fullPath = hit.Path;
            sha256 = hit.Sha256;
            size = hit.Size;
            return true;
        }

        var fileName = FileNameFor(version, format);
        if (fileName is null)
        {
            return false;
        }

        foreach (var packagesDir in EnumeratePackagesRoots())
        {
            var candidate = Path.GetFullPath(Path.Combine(packagesDir, fileName));
            var rootFull = Path.GetFullPath(packagesDir);
            if (!candidate.StartsWith(rootFull, StringComparison.OrdinalIgnoreCase)
                || !File.Exists(candidate))
            {
                continue;
            }

            var sha = ReadOrComputeSha256(candidate);
            var len = new FileInfo(candidate).Length;
            _cache[key] = (candidate, sha, len);
            fullPath = candidate;
            sha256 = sha;
            size = len;
            return true;
        }

        return false;
    }

    public bool HasPackage(string version, string format) =>
        TryResolve(version, format, out _, out _, out _);

    public static string? FileNameFor(string version, string format) => format switch
    {
        "msi" => AgentInstallScripts.MsiFileName(version),
        "rpm" => AgentInstallScripts.RpmFileName(version),
        "deb" => AgentInstallScripts.DebFileName(version),
        _ => null,
    };

    public static string RelativeUrl(string version, string format) =>
        $"/api/agent/update/{version}/{format}";

    /// <summary>
    /// Каталоги agents/packages: текущий релиз + соседние /opt/mkfw/releases/&lt;x.y.z&gt;/agents/packages.
    /// Dev (нет структуры releases) — только текущий PackagesRoot.
    /// <paramref name="baseDirectory"/> — для тестов; иначе <see cref="AppContext.BaseDirectory"/>
    /// (symlink <c>current</c> разрешается до каталога релиза).
    /// </summary>
    public static IEnumerable<string> EnumeratePackagesRoots(string? baseDirectory = null)
    {
        var current = AgentInstallScripts.PackagesRoot();
        yield return current;

        var releasesRoot = TryResolveReleasesRoot(baseDirectory ?? AppContext.BaseDirectory);
        if (releasesRoot is null)
        {
            yield break;
        }

        foreach (var dir in Directory.EnumerateDirectories(releasesRoot))
        {
            var name = Path.GetFileName(dir);
            if (!AgentVersion.IsValid(name))
            {
                continue;
            }

            var packages = Path.Combine(dir, "agents", "packages");
            if (Directory.Exists(packages)
                && !string.Equals(Path.GetFullPath(packages), Path.GetFullPath(current), StringComparison.OrdinalIgnoreCase))
            {
                yield return packages;
            }
        }
    }

    /// <summary>
    /// Каталог <c>releases</c>: родитель каталога релиза после разрешения symlink
    /// (<c>/opt/mkfw/current</c> → <c>/opt/mkfw/releases/0.13.1</c> → родитель <c>releases</c>).
    /// </summary>
    public static string? TryResolveReleasesRoot(string baseDirectory)
    {
        try
        {
            var trimmed = baseDirectory.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            if (string.IsNullOrWhiteSpace(trimmed))
            {
                return null;
            }

            var info = new DirectoryInfo(Path.GetFullPath(trimmed));
            if (!info.Exists)
            {
                return null;
            }

            // current → releases/<ver>: ResolveLinkTarget на самом каталоге
            DirectoryInfo releaseDir = info;
            try
            {
                if (info.LinkTarget is not null
                    && info.ResolveLinkTarget(returnFinalTarget: true) is DirectoryInfo resolved
                    && resolved.Exists)
                {
                    releaseDir = resolved;
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or PlatformNotSupportedException)
            {
                // нет symlink / платформа не умеет — берём как есть
            }

            var releasesRoot = releaseDir.Parent;
            if (releasesRoot is null)
            {
                return null;
            }

            if (!string.Equals(releasesRoot.Name, "releases", StringComparison.OrdinalIgnoreCase)
                && !LooksLikeReleasesLayout(releasesRoot.FullName))
            {
                return null;
            }

            return releasesRoot.FullName;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return null;
        }
    }

    private static bool LooksLikeReleasesLayout(string releasesRoot)
    {
        try
        {
            return Directory.EnumerateDirectories(releasesRoot)
                .Select(Path.GetFileName)
                .Any(n => n is not null && AgentVersion.IsValid(n));
        }
        catch
        {
            return false;
        }
    }

    private static string ReadOrComputeSha256(string path)
    {
        var sidecar = path + ".sha256";
        if (File.Exists(sidecar))
        {
            var text = File.ReadAllText(sidecar).Trim();
            // формат: "<hex>  filename" или просто hex
            var hex = text.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
            if (hex is { Length: 64 } && HexRegex().IsMatch(hex))
            {
                return hex.ToLowerInvariant();
            }
        }

        using var stream = File.OpenRead(path);
        var hash = SHA256.HashData(stream);
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    [GeneratedRegex("^[0-9a-fA-F]{64}$")]
    private static partial Regex HexRegex();
}
