using System.Reflection;
using System.Text.RegularExpressions;
using MkFw.Contracts.Agent;

namespace MkFw.Server.Agents;

/// <summary>Пути к артефактам агента и проверка адреса для команд панели.</summary>
public static partial class AgentInstallScripts
{
    public static string AgentsRoot()
    {
        var candidates = new[]
        {
            Path.Combine(AppContext.BaseDirectory, "agents"),
            Path.Combine(Directory.GetCurrentDirectory(), "agents"),
        };
        return candidates.FirstOrDefault(Directory.Exists) ?? candidates[0];
    }

    public static string PackagesRoot() => Path.Combine(AgentsRoot(), "packages");

    public static string ValidateAddress(string? hostPort) => AgentServerAddress.Validate(hostPort);

    public static bool IsValidAddress(string? hostPort) => AgentServerAddress.IsValid(hostPort);

    private static readonly AsyncLocal<string?> ProductVersionOverride = new();

    /// <summary>Только для автотестов: подменить версию сервера в текущем потоке выполнения (AsyncLocal).</summary>
    public static IDisposable OverrideProductVersionForTests(string version)
    {
        var previous = ProductVersionOverride.Value;
        ProductVersionOverride.Value = version;
        return new OverrideScope(() => ProductVersionOverride.Value = previous);
    }

    private sealed class OverrideScope(Action restore) : IDisposable
    {
        public void Dispose() => restore();
    }

    public static string ProductVersion()
    {
        if (!string.IsNullOrEmpty(ProductVersionOverride.Value))
        {
            return ProductVersionOverride.Value;
        }

        var info = Assembly.GetExecutingAssembly()
            .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?
            .InformationalVersion
            ?.Split('+')[0];
        if (!string.IsNullOrWhiteSpace(info))
        {
            return info;
        }

        return Assembly.GetExecutingAssembly().GetName().Version?.ToString(3) ?? "0.0.0";
    }

    public static string MsiFileName(string? version = null) =>
        $"mkfw-agent-{(version ?? ProductVersion())}-x64.msi";

    public static string RpmFileName(string? version = null) =>
        $"mkfw-agent-{(version ?? ProductVersion())}.x86_64.rpm";

    public static string DebFileName(string? version = null) =>
        $"mkfw-agent_{(version ?? ProductVersion())}_amd64.deb";

    /// <summary>Белый список имён файлов в /downloads/agent/{file} (без path traversal).</summary>
    public static bool TryResolvePackageFile(string fileName, out string fullPath)
    {
        fullPath = string.Empty;
        if (string.IsNullOrWhiteSpace(fileName)
            || fileName.Contains('/') || fileName.Contains('\\') || fileName.Contains("..", StringComparison.Ordinal))
        {
            return false;
        }

        var name = fileName.Trim();
        var version = ProductVersion();
        var allowed = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            MsiFileName(version),
            MsiFileName(version) + ".sha256",
            RpmFileName(version),
            RpmFileName(version) + ".sha256",
            DebFileName(version),
            DebFileName(version) + ".sha256",
        };

        if (!allowed.Contains(name) || !PackageNameRegex().IsMatch(name))
        {
            return false;
        }

        var root = Path.GetFullPath(PackagesRoot());
        var candidate = Path.GetFullPath(Path.Combine(root, name));
        if (!candidate.StartsWith(root, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (!File.Exists(candidate))
        {
            return false;
        }

        fullPath = candidate;
        return true;
    }

    [GeneratedRegex(@"^mkfw-agent[-_][0-9A-Za-z.\-]+(\.x86_64\.rpm|_amd64\.deb|-x64\.msi)(\.sha256)?$")]
    private static partial Regex PackageNameRegex();
}
