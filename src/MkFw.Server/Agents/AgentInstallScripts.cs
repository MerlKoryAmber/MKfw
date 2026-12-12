using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace MkFw.Server.Agents;

/// <summary>
/// Скрипты установки агента и проверки для однострочных команд.
/// Windows (PowerShell 5.1 без CustomTrustStore): целостность — цепочкой хэшей, не TLS:
/// отпечаток CA и SHA-256 install.ps1 вшиты в команду, SHA-256 агента вшит сервером в install.ps1.
/// </summary>
public static partial class AgentInstallScripts
{
    public const string WinAgentShaPlaceholder = "__MKFW_AGENT_WIN_SHA256__";

    private static readonly byte[] Utf8Bom = [0xEF, 0xBB, 0xBF];

    public static string InstallSh() => ReadEmbedded("install.sh");

    /// <summary>install.ps1 с BOM (PS 5.1 читает UTF-8 без BOM как ANSI) и вшитым SHA-256 агента win-x64.</summary>
    public static byte[] InstallPs1Bytes()
    {
        var text = ReadEmbedded("install.ps1").Replace(WinAgentShaPlaceholder, WinAgentSha256() ?? "missing", StringComparison.Ordinal);
        var body = Encoding.UTF8.GetBytes(text);
        return [.. Utf8Bom, .. body];
    }

    public static string InstallPs1Sha256Hex() =>
        Convert.ToHexString(SHA256.HashData(InstallPs1Bytes())).ToLowerInvariant();

    public static string? WinAgentSha256()
    {
        var path = Path.Combine(AgentsRoot(), "win-x64", "mkfw-agent.exe.sha256");
        if (!File.Exists(path))
        {
            return null;
        }

        var hex = File.ReadAllText(path).Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
        return hex is not null && Sha256Hex().IsMatch(hex) ? hex.ToLowerInvariant() : null;
    }

    public static string AgentsRoot()
    {
        var candidates = new[]
        {
            Path.Combine(AppContext.BaseDirectory, "agents"),
            Path.Combine(Directory.GetCurrentDirectory(), "agents"),
        };
        return candidates.FirstOrDefault(Directory.Exists) ?? candidates[0];
    }

    /// <summary>
    /// Адрес сервера для команд: DNS-имя, IPv4 или [IPv6], необязательный порт. Иначе — исключение
    /// (адрес вставляется в shell-команду, аудит 1b M1).
    /// </summary>
    public static string ValidateAddress(string? hostPort)
    {
        var value = (hostPort ?? string.Empty).Trim();
        if (!AddressRegex().IsMatch(value))
        {
            throw new ArgumentException(
                "Адрес сервера для агентов: имя хоста, IPv4 или [IPv6] и необязательный порт (например mkfw.example.lan:8444).");
        }

        return value;
    }

    public static bool IsValidAddress(string? hostPort) => AddressRegex().IsMatch((hostPort ?? string.Empty).Trim());

    private static string ReadEmbedded(string name)
    {
        var asm = Assembly.GetExecutingAssembly();
        var resource = asm.GetManifestResourceNames()
            .FirstOrDefault(n => n.EndsWith(name, StringComparison.OrdinalIgnoreCase))
            ?? throw new InvalidOperationException($"Не найден встроенный ресурс {name}.");
        using var stream = asm.GetManifestResourceStream(resource)
            ?? throw new InvalidOperationException($"Не удалось открыть ресурс {resource}.");
        using var reader = new StreamReader(stream, Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
        return reader.ReadToEnd();
    }

    [GeneratedRegex(@"^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*|\[[0-9A-Fa-f:.]+\])(?::[0-9]{1,5})?$")]
    private static partial Regex AddressRegex();

    [GeneratedRegex("^[0-9A-Fa-f]{64}$")]
    private static partial Regex Sha256Hex();
}
