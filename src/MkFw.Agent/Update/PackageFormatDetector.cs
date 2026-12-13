using MkFw.Agent.Monitoring;

namespace MkFw.Agent.Update;

/// <summary>
/// Как агент установлен: Windows → msi; Linux → rpm, если бинарник принадлежит пакету (<c>rpm -qf</c>),
/// deb — если <c>dpkg -S</c>. Не определилось (запуск из каталога сборки, tar) — null: самообновление недоступно.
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
        bool? isWindows = null)
    {
        if (isWindows ?? OperatingSystem.IsWindows())
        {
            return "msi";
        }

        var path = ownBinaryPath ?? Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(path))
        {
            return null;
        }

        run ??= static (file, args) => ProcessRunner.Run(file, args, QueryTimeout);

        var rpm = run("rpm", ["-qf", path]);
        if (rpm.ExitCode == 0 && IsOwnPackage(rpm.Stdout))
        {
            return "rpm";
        }

        var dpkg = run("dpkg", ["-S", path]);
        if (dpkg.ExitCode == 0 && IsOwnPackage(dpkg.Stdout))
        {
            return "deb";
        }

        return null;
    }

    /// <summary>rpm -qf: «mkfw-agent-0.13.0-1.x86_64»; dpkg -S: «mkfw-agent: /opt/mkfw-agent/mkfw-agent».</summary>
    private static bool IsOwnPackage(string output) =>
        output.TrimStart().StartsWith(PackageName, StringComparison.Ordinal);
}
