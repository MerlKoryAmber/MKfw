namespace MkFw.Server.Agents;

/// <summary>
/// Однострочные команды установки агента. Ничего скачанного не выполняется без проверки:
/// Linux — CA по отпечатку, дальше curl --cacert (проверяет цепочку и имя);
/// Windows — CA по отпечатку, install.ps1 по SHA-256 из команды, агент по SHA-256 из install.ps1.
/// Токен: Linux — во временный файл 600 (не в аргументах sudo/ps), Windows — в том же процессе.
/// </summary>
public static class InstallCommandBuilder
{
    public static string BuildLinux(string serverHostPort, string caFingerprintSha256Hex, string rawToken)
    {
        var fp = caFingerprintSha256Hex.Trim().ToLowerInvariant();
        var server = AgentInstallScripts.ValidateAddress(serverHostPort);
        var token = EnsureToken(rawToken);
        // В подоболочке ( … ): exit при ошибке не закрывает терминал/SSH (аудит 1b M12); trap чистит временные файлы.
        return "(CA=$(mktemp) && T=$(mktemp) && trap 'rm -f \"$CA\" \"$T\"' EXIT"
               + $" && printf '%s' '{token}' > \"$T\""
               + $" && curl -fsSk \"https://{server}/api/agent/ca\" -o \"$CA\""
               + " && FP=$(sha256sum \"$CA\" | awk '{print tolower($1)}')"
               + $" && if [ \"$FP\" != \"{fp}\" ]; then echo \"Отпечаток CA не совпал (ожидалось {fp}, получено $FP)\" >&2; exit 1; fi"
               + $" && curl -fsSL --cacert \"$CA\" \"https://{server}/api/agent/install.sh\""
               + $" | sudo bash -s -- --server '{server}' --ca-file \"$CA\" --token-file \"$T\")";
    }

    public static string BuildWindows(string serverHostPort, string caFingerprintSha256Hex, string rawToken)
    {
        var fp = caFingerprintSha256Hex.Trim().ToLowerInvariant();
        var server = AgentInstallScripts.ValidateAddress(serverHostPort);
        var token = EnsureToken(rawToken);
        var scriptSha = AgentInstallScripts.InstallPs1Sha256Hex();
        // PS 5.1: TLS-проверку по своему CA не сделать (нет CustomTrustStore) — скачивание без проверки TLS,
        // целостность — хэшами. PS 7: -SkipCertificateCheck. Токен по сети здесь не передаётся.
        return "$ErrorActionPreference='Stop'; $ca=$null; $s=$null; "
               + "[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12; "
               + "$prev=[Net.ServicePointManager]::ServerCertificateValidationCallback; "
               + "function Get-MkFw([string]$u,[string]$f){ if($PSVersionTable.PSVersion.Major -ge 6){ Invoke-WebRequest -Uri $u -OutFile $f -SkipCertificateCheck -UseBasicParsing } else { [Net.ServicePointManager]::ServerCertificateValidationCallback={$true}; try { (New-Object Net.WebClient).DownloadFile($u,$f) } finally { [Net.ServicePointManager]::ServerCertificateValidationCallback=$prev } } }; "
               + "try { "
               + "$ca=Join-Path $env:TEMP ('mkfw-ca-'+[guid]::NewGuid().ToString('N')+'.pem'); "
               + $"Get-MkFw 'https://{server}/api/agent/ca' $ca; "
               + "$fp=(Get-FileHash -LiteralPath $ca -Algorithm SHA256).Hash.ToLowerInvariant(); "
               + $"if($fp -ne '{fp}'){{ throw \"Отпечаток CA не совпал (ожидалось {fp}, получено $fp)\" }}; "
               + "$s=Join-Path $env:TEMP ('mkfw-install-'+[guid]::NewGuid().ToString('N')+'.ps1'); "
               + $"Get-MkFw 'https://{server}/api/agent/install.ps1' $s; "
               + "$h=(Get-FileHash -LiteralPath $s -Algorithm SHA256).Hash.ToLowerInvariant(); "
               + $"if($h -ne '{scriptSha}'){{ throw 'Скрипт установки не совпал с ожидаемым — получите новую команду в панели.' }}; "
               + $"& $s -Server '{server}' -CaFile $ca -Token '{token}' "
               + "} finally { if($s){ Remove-Item -LiteralPath $s -ErrorAction SilentlyContinue }; if($ca){ Remove-Item -LiteralPath $ca -ErrorAction SilentlyContinue } }";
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
