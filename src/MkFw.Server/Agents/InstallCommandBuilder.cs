namespace MkFw.Server.Agents;

/// <summary>
/// Готовые строки установки штатными пакетами ОС (MSI / dnf / apt + configure).
/// Токен в Linux — через stdin в configure (--token-file -), не в аргументах sudo/ps.
/// </summary>
public static class InstallCommandBuilder
{
    public static string BuildWindowsMsiexec(string serverHostPort, string caFingerprintSha256Hex, string rawToken)
    {
        var server = AgentInstallScripts.ValidateAddress(serverHostPort);
        var fp = NormalizeFingerprint(caFingerprintSha256Hex);
        var token = EnsureToken(rawToken);
        var msi = AgentInstallScripts.MsiFileName();
        return $"msiexec /i {msi} SERVER={server} CA_FINGERPRINT={fp} TOKEN={token} /qn";
    }

    public static string BuildLinuxRpmInstall()
    {
        var rpm = AgentInstallScripts.RpmFileName();
        return $"sudo dnf install ./{rpm}";
    }

    public static string BuildLinuxDebInstall()
    {
        var deb = AgentInstallScripts.DebFileName();
        return $"sudo apt install ./{deb}";
    }

    public static string BuildLinuxConfigure(string serverHostPort, string caFingerprintSha256Hex, string rawToken)
    {
        var server = AgentInstallScripts.ValidateAddress(serverHostPort);
        var fp = NormalizeFingerprint(caFingerprintSha256Hex);
        var token = EnsureToken(rawToken);
        return $"printf '%s' '{token}' | sudo mkfw-agent configure --server {server} --ca-fingerprint {fp} --token-file -";
    }

    private static string NormalizeFingerprint(string hex)
    {
        var fp = hex.Trim().ToLowerInvariant();
        if (fp.Length != 64 || fp.Any(c => !Uri.IsHexDigit(c)))
        {
            throw new ArgumentException("Отпечаток CA: ожидается 64 hex-символа.");
        }

        return fp;
    }

    /// <summary>Токен — base64url (без кавычек и спецсимволов shell); иное — ошибка, не экранирование.</summary>
    private static string EnsureToken(string rawToken)
    {
        var t = rawToken.Trim();
        if (t.Length is 0 or > AgentInputLimits.Token || t.Any(c => !(char.IsAsciiLetterOrDigit(c) || c is '-' or '_')))
        {
            throw new ArgumentException("Некорректный токен регистрации.");
        }

        return t;
    }
}
