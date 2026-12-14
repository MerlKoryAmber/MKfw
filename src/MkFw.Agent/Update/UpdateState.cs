using System.Text.Json;

namespace MkFw.Agent.Update;

/// <summary>Состояния update-state.json.</summary>
public static class UpdateStatus
{
    /// <summary>Скачивание/проверка — установка ещё не запущена (после рестарта агента = прервано).</summary>
    public const string Preparing = "Preparing";

    /// <summary>Установка запущена вне службы, сторож (если есть) взведён.</summary>
    public const string Installing = "Installing";

    /// <summary>Итоговые состояния (запись остаётся как отметка «этот RequestId уже обработан»).</summary>
    public const string Succeeded = "Succeeded";
    public const string RolledBack = "RolledBack";
    public const string Failed = "Failed";

    public static bool IsTerminal(string? status) =>
        status is Succeeded or RolledBack or Failed;
}

/// <summary>Коды причин отчёта (UpdateResultRequest.Reason).</summary>
public static class UpdateReason
{
    public const string NoRollbackPackage = "NoRollbackPackage";
    public const string DownloadFailed = "DownloadFailed";
    public const string HashMismatch = "HashMismatch";
    public const string DiskSpace = "DiskSpace";
    public const string InstallFailed = "InstallFailed";
    /// <summary>Откат сторожем: новая версия не вышла на связь (не сбой msiexec/rpm).</summary>
    public const string NoContact = "NoContact";
    public const string InvalidRequest = "InvalidRequest";
    public const string FormatMismatch = "FormatMismatch";
    public const string UnsafePath = "UnsafePath";
    public const string Interrupted = "Interrupted";
    public const string VersionMismatch = "VersionMismatch";
}

/// <summary>Состояние самообновления: <c>&lt;dataDir&gt;/update-state.json</c> (JSON camelCase, атомарная запись).</summary>
public sealed class UpdateState
{
    public Guid RequestId { get; set; }

    public string FromVersion { get; set; } = "";

    public string ToVersion { get; set; } = "";

    /// <summary>msi | rpm | deb.</summary>
    public string Format { get; set; } = "";

    /// <summary>См. <see cref="UpdateStatus"/>.</summary>
    public string Status { get; set; } = UpdateStatus.Preparing;

    public bool AllowNoRollback { get; set; }

    public DateTimeOffset StartedAtUtc { get; set; }

    /// <summary>Сколько минут ждёт сторож (из ответа сервера, с ограничением диапазона).</summary>
    public int GuardMinutes { get; set; }

    /// <summary>Срок ожидания итога установки (старт установки + GuardMinutes); он же момент срабатывания сторожа, если он взведён.</summary>
    public DateTimeOffset? GuardDeadlineUtc { get; set; }

    public bool GuardArmed { get; set; }

    public string? NewPackagePath { get; set; }

    public string? NewPackageSha256 { get; set; }

    public string? RollbackVersion { get; set; }

    public string? RollbackPackagePath { get; set; }

    public string? RollbackPackageSha256 { get; set; }

    /// <summary>Итог (для терминальных состояний): код причины и хвост лога — пока отчёт не доставлен серверу.</summary>
    public string? Reason { get; set; }

    public string? Detail { get; set; }

    /// <summary>Итог доставлен серверу (update-result) — повторять не нужно.</summary>
    public bool ResultReported { get; set; }

    /// <summary>Сторож снят (или не взводился) — можно чистить каталог updates и отметку update-ok.</summary>
    public bool GuardDisarmed { get; set; }

    /// <summary>Каталог updates и отметка update-ok убраны.</summary>
    public bool CleanedUp { get; set; }
}

/// <summary>Чтение/запись update-state.json: запись атомарная (tmp → flush → move).</summary>
public static class UpdateStateStore
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true,
    };

    /// <summary>null — файла нет или он повреждён (повреждённый не считается состоянием).</summary>
    public static UpdateState? Read(string path)
    {
        try
        {
            if (!File.Exists(path))
            {
                return null;
            }

            var json = File.ReadAllText(path);
            if (string.IsNullOrWhiteSpace(json))
            {
                return null;
            }

            return JsonSerializer.Deserialize<UpdateState>(json, JsonOptions);
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    public static void Write(string path, UpdateState state)
    {
        var dir = Path.GetDirectoryName(path);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        var tmp = path + ".tmp";
        var json = JsonSerializer.Serialize(state, JsonOptions);
        var options = new FileStreamOptions
        {
            Mode = FileMode.Create,
            Access = FileAccess.Write,
            Share = FileShare.None,
        };
        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        }

        using (var fs = new FileStream(tmp, options))
        {
            using (var w = new StreamWriter(fs, new System.Text.UTF8Encoding(false), leaveOpen: true))
            {
                w.Write(json);
            }

            fs.Flush(flushToDisk: true);
        }

        File.Move(tmp, path, overwrite: true);
    }

    public static void Delete(string path)
    {
        try
        {
            File.Delete(path);
            File.Delete(path + ".tmp");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // не критично
        }
    }
}
