using System.Runtime.Versioning;
using MkFw.Agent.Monitoring;

namespace MkFw.Agent.Update;

/// <summary>
/// Как агент установлен: Windows → msi только если бинарник из <c>Program Files\MKFW\Agent</c>
/// или продукт есть в реестре Uninstall; Linux → rpm (<c>rpm -qf</c>) / deb (<c>dpkg -S</c>).
/// Не определилось (запуск из каталога сборки, tar) — null: самообновление недоступно.
/// </summary>
public static class PackageFormatDetector
{
    private const string PackageName = "mkfw-agent";
    private static readonly TimeSpan QueryTimeout = TimeSpan.FromSeconds(10);

    private static readonly Lazy<string?> Cached = new(() => Detect());

    /// <summary>Результат для текущего процесса (определяется один раз).</summary>
    public static string? Current => Cached.Value;

    public static string? Detect(
        string? ownBinaryPath = null,
        Func<string, IReadOnlyList<string>, (int ExitCode, string Stdout, string Stderr)>? run = null,
        bool? isWindows = null,
        Func<string?, bool>? windowsMsiInstalled = null)
    {
        if (isWindows ?? OperatingSystem.IsWindows())
        {
            var path = ownBinaryPath ?? Environment.ProcessPath;
            var check = windowsMsiInstalled ?? IsWindowsMsiInstall;
            return check(path) ? "msi" : null;
        }

        var linuxPath = ownBinaryPath ?? Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(linuxPath))
        {
            return null;
        }

        run ??= static (file, args) => ProcessRunner.Run(file, args, QueryTimeout);

        var rpm = run("rpm", ["-qf", linuxPath]);
        if (rpm.ExitCode == 0 && IsOwnPackage(rpm.Stdout))
        {
            return "rpm";
        }

        var dpkg = run("dpkg", ["-S", linuxPath]);
        if (dpkg.ExitCode == 0 && IsOwnPackage(dpkg.Stdout))
        {
            return "deb";
        }

        return null;
    }

    /// <summary>
    /// MSI: путь под Program Files\MKFW\Agent либо ключ Uninstall с DisplayName «MK FW Agent».
    /// </summary>
    public static bool IsWindowsMsiInstall(string? ownBinaryPath)
    {
        if (!string.IsNullOrWhiteSpace(ownBinaryPath))
        {
            try
            {
                var full = Path.GetFullPath(ownBinaryPath);
                var pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
                if (!string.IsNullOrEmpty(pf))
                {
                    var expected = Path.Combine(pf, "MKFW", "Agent");
                    if (full.StartsWith(expected + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)
                        || full.StartsWith(expected + Path.AltDirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)
                        || string.Equals(Path.GetDirectoryName(full), expected, StringComparison.OrdinalIgnoreCase))
                    {
                        return true;
                    }
                }
            }
            catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
            {
                // fall through
            }
        }

        return OperatingSystem.IsWindows() && HasUninstallProduct("MK FW Agent");
    }

    [SupportedOSPlatform("windows")]
    private static bool HasUninstallProduct(string displayName)
    {
        foreach (var sub in new[]
                 {
                     @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                     @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
                 })
        {
            try
            {
                using var root = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(sub);
                if (root is null)
                {
                    continue;
                }

                foreach (var name in root.GetSubKeyNames())
                {
                    using var child = root.OpenSubKey(name);
                    var dn = child?.GetValue("DisplayName") as string;
                    if (string.Equals(dn, displayName, StringComparison.OrdinalIgnoreCase))
                    {
                        return true;
                    }
                }
            }
            catch (Exception ex) when (ex is System.Security.SecurityException or IOException or UnauthorizedAccessException)
            {
                // нет доступа к реестру — не msi
            }
        }

        return false;
    }

    /// <summary>rpm -qf: «mkfw-agent-0.13.0-1.x86_64»; dpkg -S: «mkfw-agent: /opt/mkfw-agent/mkfw-agent».</summary>
    private static bool IsOwnPackage(string output) =>
        output.TrimStart().StartsWith(PackageName, StringComparison.Ordinal);
}
