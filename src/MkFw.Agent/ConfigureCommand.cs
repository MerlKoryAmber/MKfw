using System.Diagnostics;
using System.Text;
using System.Text.Json;
using MkFw.Contracts.Agent;

namespace MkFw.Agent;

/// <summary>
/// <c>mkfw-agent configure</c>: конфиг без токена, токен в enroll.token, перезапуск службы, ожидание enrolled.ok.
/// </summary>
public static class ConfigureCommand
{
    public static async Task<int> RunAsync(string[] args)
    {
        string? server = null;
        string? fingerprint = null;
        string? tokenFile = null;
        string? tokenInline = null;
        string? enrollFile = null;
        var waitEnrolled = true;

        for (var i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--enroll-file" when i + 1 < args.Length:
                    enrollFile = args[++i];
                    break;
                case "--server" when i + 1 < args.Length:
                    server = args[++i];
                    break;
                case "--ca-fingerprint" when i + 1 < args.Length:
                    fingerprint = args[++i];
                    break;
                case "--token-file" when i + 1 < args.Length:
                    tokenFile = args[++i];
                    break;
                case "--token" when i + 1 < args.Length:
                    tokenInline = args[++i];
                    break;
                case "--no-wait":
                    waitEnrolled = false;
                    break;
                case "-h" or "--help":
                    PrintUsage();
                    return 0;
                default:
                    Console.Error.WriteLine($"Неизвестный аргумент: {args[i]}");
                    PrintUsage();
                    return 1;
            }
        }

        try
        {
            if (!string.IsNullOrWhiteSpace(enrollFile))
            {
                (server, fingerprint, tokenInline) = await ReadEnrollJsonAsync(enrollFile).ConfigureAwait(false);
            }

            server = MsiEnrollPlaceholders.IsUnset(server) ? null : server;
            fingerprint = MsiEnrollPlaceholders.IsUnset(fingerprint) ? null : fingerprint;
            tokenInline = MsiEnrollPlaceholders.IsUnset(tokenInline) ? null : tokenInline;

            var address = AgentServerAddress.Validate(server);
            if (!CaBootstrap.IsValidFingerprint(fingerprint))
            {
                throw new ArgumentException("Отпечаток CA: ожидается 64 hex-символа.");
            }

            var token = await ReadTokenAsync(tokenFile, tokenInline).ConfigureAwait(false);
            if (string.IsNullOrWhiteSpace(token))
            {
                throw new ArgumentException("Токен регистрации пуст.");
            }

            ValidateToken(token);

            var fp = CaBootstrap.NormalizeFingerprint(fingerprint)!;
            var dataDir = AgentPaths.ResolveDataDir(new Configuration.AgentOptions());
            var configPath = AgentPaths.ResolveConfigPath();

            Directory.CreateDirectory(dataDir);
            AgentIdentity.RestrictDataDir(dataDir);
            var configDir = Path.GetDirectoryName(configPath);
            if (!string.IsNullOrEmpty(configDir))
            {
                Directory.CreateDirectory(configDir);
            }

            var serverUrl = "https://" + address;
            var json = JsonSerializer.Serialize(
                new Dictionary<string, object>
                {
                    ["MkFwAgent"] = new Dictionary<string, string>
                    {
                        ["ServerUrl"] = serverUrl,
                        ["TrustCaPath"] = AgentPaths.CaPath(dataDir),
                        ["DataDir"] = dataDir,
                        ["CaFingerprintSha256"] = fp,
                    },
                },
                new JsonSerializerOptions { WriteIndented = true });

            await File.WriteAllTextAsync(configPath, json + Environment.NewLine, new UTF8Encoding(false))
                .ConfigureAwait(false);
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(
                    configPath,
                    UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead);
            }

            var tokenPath = AgentPaths.TokenPath(dataDir);
            await AgentIdentity.WriteSecretAsync(tokenPath, token.Trim(), CancellationToken.None).ConfigureAwait(false);
            AgentIdentity.RestrictFile(tokenPath);

            var enrolled = AgentPaths.EnrolledOkPath(dataDir);
            if (File.Exists(enrolled))
            {
                File.Delete(enrolled);
            }

            RestartService();
            if (!waitEnrolled)
            {
                Console.WriteLine("Конфигурация записана; ожидание регистрации пропущено (--no-wait).");
                return 0;
            }

            var ok = await WaitEnrolledAsync(enrolled, TimeSpan.FromSeconds(60)).ConfigureAwait(false);
            if (ok)
            {
                Console.WriteLine("Агент зарегистрирован успешно.");
                return 0;
            }

            Console.Error.WriteLine("Таймаут: файл enrolled.ok не появился за 60 с. Проверьте журнал службы mkfw-agent.");
            return 1;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine(ex.Message);
            return 1;
        }
    }

    public static void ValidateInputs(string? server, string? fingerprint, string token)
    {
        AgentServerAddress.Validate(server);
        if (!CaBootstrap.IsValidFingerprint(fingerprint))
        {
            throw new ArgumentException("Отпечаток CA: ожидается 64 hex-символа.");
        }

        ValidateToken(token);
    }

    public static void ValidateToken(string token)
    {
        if (string.IsNullOrWhiteSpace(token))
        {
            throw new ArgumentException("Токен регистрации пуст.");
        }

        var t = token.Trim();
        if (t.Length is 0 or > 128 || t.Any(c => !(char.IsAsciiLetterOrDigit(c) || c is '-' or '_')))
        {
            throw new ArgumentException("Некорректный токен регистрации.");
        }
    }

    /// <summary>Пишет токен с правами 600 на Unix (для тестов и configure).</summary>
    public static async Task WriteTokenFileAsync(string path, string token, CancellationToken ct = default)
    {
        await AgentIdentity.WriteSecretAsync(path, token.Trim(), ct).ConfigureAwait(false);
        AgentIdentity.RestrictFile(path);
    }

    private static async Task<string> ReadTokenAsync(string? tokenFile, string? tokenInline)
    {
        if (!string.IsNullOrEmpty(tokenInline))
        {
            return tokenInline.Trim();
        }

        if (string.IsNullOrEmpty(tokenFile))
        {
            throw new ArgumentException("Укажите --token-file <путь|-> или --token.");
        }

        if (tokenFile == "-")
        {
            using var reader = new StreamReader(Console.OpenStandardInput(), Encoding.UTF8);
            return (await reader.ReadToEndAsync().ConfigureAwait(false)).Trim();
        }

        return (await File.ReadAllTextAsync(tokenFile).ConfigureAwait(false)).Trim();
    }

    private static void RestartService()
    {
        if (OperatingSystem.IsWindows())
        {
            Run("sc.exe", "stop mkfw-agent");
            Run("sc.exe", "start mkfw-agent");
            return;
        }

        Run("systemctl", "daemon-reload");
        Run("systemctl", "enable mkfw-agent.service");
        Run("systemctl", "restart mkfw-agent.service");
    }

    private static void Run(string file, string args)
    {
        using var p = Process.Start(new ProcessStartInfo
        {
            FileName = file,
            Arguments = args,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        });
        p?.WaitForExit(60_000);
    }

    private static async Task<bool> WaitEnrolledAsync(string path, TimeSpan timeout)
    {
        var deadline = DateTime.UtcNow + timeout;
        while (DateTime.UtcNow < deadline)
        {
            if (File.Exists(path))
            {
                return true;
            }

            await Task.Delay(500).ConfigureAwait(false);
        }

        return false;
    }

    public static async Task<(string Server, string Fingerprint, string Token)> ReadEnrollJsonAsync(string path)
    {
        var json = await File.ReadAllTextAsync(path).ConfigureAwait(false);
        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;
        var server = root.TryGetProperty("server", out var s) ? s.GetString() : null;
        var fp = root.TryGetProperty("caFingerprint", out var f) ? f.GetString() : null;
        var token = root.TryGetProperty("token", out var t) ? t.GetString() : null;
        if (string.IsNullOrWhiteSpace(server) || string.IsNullOrWhiteSpace(fp) || string.IsNullOrWhiteSpace(token))
        {
            throw new ArgumentException("enroll.json: нужны поля server, caFingerprint, token.");
        }

        return (server, fp, token);
    }

    private static void PrintUsage()
    {
        Console.WriteLine(
            "Использование: mkfw-agent configure --server <хост:порт> --ca-fingerprint <hex64> --token-file <путь|->");
        Console.WriteLine("  или: mkfw-agent configure --enroll-file /etc/mkfw-agent/enroll.json");
    }
}
