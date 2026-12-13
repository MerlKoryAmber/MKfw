using System.Net.Http.Json;
using System.Text;
using System.Text.RegularExpressions;
using MkFw.Contracts.Agent;

namespace MkFw.Agent.Update;

/// <summary>Что делать с незавершённым обновлением, когда агент снова на связи.</summary>
public enum ReconcileAction
{
    /// <summary>Итога ещё нет (установка идёт / сторож не сработал).</summary>
    Wait,

    /// <summary>Версия = целевая: отметка update-ok, снять сторожа, отчёт Installed.</summary>
    Succeeded,

    /// <summary>Версия прежняя, сторож отработал откат.</summary>
    RolledBack,

    /// <summary>Версия прежняя, установка не удалась или итога нет к сроку.</summary>
    InstallFailed,

    /// <summary>Версия ни исходная, ни целевая.</summary>
    VersionMismatch,
}

public sealed partial class AgentUpdater
{
    private const int MaxDetailChars = 2000;

    /// <summary>Коды выхода msiexec, означающие успех установки (3010/1641 — нужна перезагрузка).</summary>
    private static readonly HashSet<int> InstallSuccessExitCodes = [0, 1641, 3010];

    private static readonly Regex SecretRegex = new(
        @"(?i)\b(token|password|secret)\b(\s*[=:]\s*)\S+",
        RegexOptions.CultureInvariant | RegexOptions.Compiled);

    /// <summary>Чистая логика: сверка состояния установки с текущей версией (для автотестов).</summary>
    public static ReconcileAction Decide(
        UpdateState state,
        string currentVersion,
        DateTimeOffset now,
        bool guardDone,
        int? installExitCode)
    {
        if (AgentVersion.Compare(currentVersion, state.ToVersion) == 0 && AgentVersion.IsValid(currentVersion))
        {
            return ReconcileAction.Succeeded;
        }

        var isOld = AgentVersion.IsValid(currentVersion)
                    && (AgentVersion.Compare(currentVersion, state.FromVersion) == 0
                        || (state.RollbackVersion is not null
                            && AgentVersion.Compare(currentVersion, state.RollbackVersion) == 0));
        if (!isOld)
        {
            return ReconcileAction.VersionMismatch;
        }

        if (guardDone)
        {
            return ReconcileAction.RolledBack;
        }

        if (installExitCode is { } code && !InstallSuccessExitCodes.Contains(code))
        {
            return ReconcileAction.InstallFailed;
        }

        var deadline = (state.GuardDeadlineUtc ?? state.StartedAtUtc.AddMinutes(state.GuardMinutes)) + InstallResultGrace;
        return now > deadline ? ReconcileAction.InstallFailed : ReconcileAction.Wait;
    }

    /// <summary>
    /// Вызывать после каждого успешного опроса: сверить update-state.json с версией запущенного агента,
    /// дослать недоставленный отчёт, снять сторожа, почистить каталог updates.
    /// </summary>
    public async Task ReconcileAsync(HttpClient http, string currentVersion, CancellationToken ct)
    {
        var state = UpdateStateStore.Read(_statePath);
        if (state is null)
        {
            return;
        }

        if (state.Status == UpdateStatus.Preparing)
        {
            // подготовка выполняется внутри HandleAsync; если мы здесь — процесс перезапускали
            await FinishAsync(http, state, UpdateStatus.Failed, UpdateReason.Interrupted,
                "Подготовка обновления прервана перезапуском агента.", ct).ConfigureAwait(false);
            return;
        }

        if (state.Status != UpdateStatus.Installing)
        {
            await ProcessTerminalAsync(http, state, ct).ConfigureAwait(false);
            return;
        }

        var guardDone = File.Exists(Path.Combine(_updatesDir, UpdateGuardScripts.GuardDoneName));
        var action = Decide(state, currentVersion, _now(), guardDone, ReadInstallExit());
        switch (action)
        {
            case ReconcileAction.Wait:
                return;

            case ReconcileAction.Succeeded:
                // отметка ДО снятия сторожа: если снять не выйдет, сторож увидит её и откат не сделает
                File.WriteAllText(_okPath, state.RequestId.ToString("D"));
                state.Status = UpdateStatus.Succeeded;
                state.Reason = null;
                state.Detail = null;
                Save(state);
                _logger.LogInformation("Агент обновлён {From} → {To}", state.FromVersion, state.ToVersion);
                await ProcessTerminalAsync(http, state, ct).ConfigureAwait(false);
                return;

            case ReconcileAction.RolledBack:
                _logger.LogWarning("Сторож откатил обновление {From} → {To}", state.FromVersion, state.ToVersion);
                await FinishAsync(http, state, UpdateStatus.RolledBack, UpdateReason.InstallFailed,
                    BuildDetail(), ct).ConfigureAwait(false);
                return;

            case ReconcileAction.InstallFailed:
                _logger.LogWarning("Обновление {From} → {To} не удалось", state.FromVersion, state.ToVersion);
                await FinishAsync(http, state, UpdateStatus.Failed, UpdateReason.InstallFailed,
                    BuildDetail(), ct).ConfigureAwait(false);
                return;

            default:
                await FinishAsync(http, state, UpdateStatus.Failed, UpdateReason.VersionMismatch,
                    $"Запущена версия {currentVersion}, ожидалась {state.ToVersion} или {state.FromVersion}.", ct)
                    .ConfigureAwait(false);
                return;
        }
    }

    /// <summary>Зафиксировать итог (запись состояния) и довести до конца: сторож, отчёт, чистка.</summary>
    private async Task FinishAsync(
        HttpClient http,
        UpdateState state,
        string status,
        string? reason,
        string? detail,
        CancellationToken ct)
    {
        state.Status = status;
        state.Reason = reason;
        state.Detail = Trunc(detail, MaxDetailChars);
        Save(state);
        await ProcessTerminalAsync(http, state, ct).ConfigureAwait(false);
    }

    /// <summary>Идемпотентно: снять сторожа → доставить отчёт → почистить; недоделанное повторится при следующем опросе.</summary>
    private async Task ProcessTerminalAsync(HttpClient http, UpdateState state, CancellationToken ct)
    {
        if (!state.GuardDisarmed)
        {
            state.GuardDisarmed = !state.GuardArmed || await SafeDisarmAsync(ct).ConfigureAwait(false);
            Save(state);
        }

        if (!state.ResultReported)
        {
            var apiStatus = state.Status switch
            {
                UpdateStatus.Succeeded => "Installed",
                UpdateStatus.RolledBack => "RolledBack",
                _ => "Failed",
            };
            state.ResultReported = await TryReportAsync(http, state, apiStatus, state.Reason, state.Detail, ct)
                .ConfigureAwait(false);
            Save(state);
        }

        if (state.GuardDisarmed && !state.CleanedUp)
        {
            CleanupUpdateFiles();
            state.CleanedUp = true;
            Save(state);
        }
    }

    private async Task<bool> SafeDisarmAsync(CancellationToken ct)
    {
        try
        {
            return await _installer.DisarmGuardAsync(ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogWarning(ex, "Не удалось снять сторожа обновления");
            return false;
        }
    }

    private async Task<bool> TryReportAsync(
        HttpClient http,
        UpdateState state,
        string status,
        string? reason,
        string? detail,
        CancellationToken ct)
    {
        var body = new UpdateResultRequest
        {
            RequestId = state.RequestId,
            FromVersion = state.FromVersion,
            ToVersion = state.ToVersion,
            Status = status,
            Reason = reason,
            Detail = string.IsNullOrEmpty(detail) ? null : Trunc(detail, MaxDetailChars),
        };

        try
        {
            using var response = await http.PostAsJsonAsync("api/agent/update-result", body, JsonOptions, ct)
                .ConfigureAwait(false);
            if (response.IsSuccessStatusCode)
            {
                return true;
            }

            var code = (int)response.StatusCode;
            // клиентская ошибка (кроме 403/408/429) повтором не лечится — не зацикливаемся
            if (code is >= 400 and < 500 && code is not (403 or 408 or 429))
            {
                _logger.LogWarning("update-result ({Status}) отклонён сервером: HTTP {Code}", status, code);
                return true;
            }

            _logger.LogWarning("update-result ({Status}): HTTP {Code}, повтор при следующем опросе", status, code);
            return false;
        }
        catch (Exception ex) when (!ct.IsCancellationRequested && ex is HttpRequestException or OperationCanceledException)
        {
            _logger.LogWarning(ex, "update-result ({Status}) не доставлен, повтор при следующем опросе", status);
            return false;
        }
    }

    private void CleanupUpdateFiles()
    {
        try
        {
            if (Directory.Exists(_updatesDir))
            {
                Directory.Delete(_updatesDir, recursive: true);
            }

            File.Delete(_okPath);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _logger.LogWarning(ex, "Очистка файлов обновления");
        }
    }

    private int? ReadInstallExit()
    {
        try
        {
            var path = Path.Combine(_updatesDir, UpdateGuardScripts.InstallExitName);
            return File.Exists(path) && int.TryParse(File.ReadAllText(path).Trim(), out var code) ? code : null;
        }
        catch (IOException)
        {
            return null;
        }
    }

    /// <summary>Хвост логов (≤ 2 КБ): журнал сторожа и установщика; секреты вида token=… скрыты.</summary>
    private string BuildDetail()
    {
        var sb = new StringBuilder();
        foreach (var name in new[] { UpdateGuardScripts.GuardLogName, UpdateGuardScripts.InstallLogName })
        {
            var tail = ReadTail(Path.Combine(_updatesDir, name), MaxDetailChars / 2);
            if (tail.Length > 0)
            {
                sb.Append('[').Append(name).AppendLine("]").AppendLine(tail);
            }
        }

        var text = sb.ToString().Trim();
        return text.Length == 0 ? "Лог установщика недоступен." : text[^Math.Min(text.Length, MaxDetailChars)..];
    }

    /// <summary>Последние <paramref name="maxChars"/> символов файла; UTF-16 (msiexec) и ANSI/UTF-8; секреты скрыты.</summary>
    public static string ReadTail(string path, int maxChars)
    {
        try
        {
            if (!File.Exists(path))
            {
                return "";
            }

            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            var take = (int)Math.Min(fs.Length, maxChars * 4L);
            fs.Seek(-take, SeekOrigin.End);
            var buf = new byte[take];
            var n = fs.Read(buf, 0, take);
            var utf16 = n >= 2 && (buf[0] == 0xFF && buf[1] == 0xFE || buf.Take(64).Count(b => b == 0) > 16);
            var text = utf16 ? Encoding.Unicode.GetString(buf, 0, n - n % 2) : Encoding.UTF8.GetString(buf, 0, n);
            text = text.Replace("\0", "").Replace("\uFEFF", "").Trim();
            text = text.Length <= maxChars ? text : text[^maxChars..];
            return SecretRegex.Replace(text, "$1$2***");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return "";
        }
    }
}
