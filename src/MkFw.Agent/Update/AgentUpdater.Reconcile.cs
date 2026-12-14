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

    /// <summary>
    /// Предельный срок ожидания итога.
    /// Если сторож уже захватил решение (<paramref name="guardStartedAtUtc"/>) — отсчёт от этого момента
    /// (хост мог быть выключен до <c>StartWhenAvailable</c>). Иначе — дедлайн сторожа + grace + boot-grace + запас.
    /// </summary>
    public static DateTimeOffset OutcomeDeadline(UpdateState state, DateTimeOffset? guardStartedAtUtc = null)
    {
        if (guardStartedAtUtc is { } started)
        {
            return started + GuardOutcomeAllowance;
        }

        return (state.GuardDeadlineUtc ?? state.StartedAtUtc.AddMinutes(state.GuardMinutes))
            + InstallResultGrace
            + TimeSpan.FromMinutes(DefaultBootGraceMinutes)
            + GuardOutcomeAllowance;
    }

    /// <summary>Чистая логика: сверка состояния установки с текущей версией (для автотестов).</summary>
    public static ReconcileAction Decide(
        UpdateState state,
        string currentVersion,
        DateTimeOffset now,
        bool guardDone,
        int? installExitCode,
        GuardDoneInfo? guardInfo = null,
        bool guardStarted = false,
        DateTimeOffset? guardStartedAtUtc = null)
    {
        var pastDeadline = now > OutcomeDeadline(state, guardStarted ? guardStartedAtUtc : null);

        if (AgentVersion.Compare(currentVersion, state.ToVersion) == 0 && AgentVersion.IsValid(currentVersion))
        {
            // сторож уже захватил решение — не считаем успех, пока не будет guard.done / снятия
            if (guardStarted && !guardDone)
            {
                return pastDeadline ? ReconcileAction.InstallFailed : ReconcileAction.Wait;
            }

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
            if (guardInfo is null)
            {
                // старый маркер без кодов — считаем откат состоявшимся (совместимость)
                return ReconcileAction.RolledBack;
            }

            if (guardInfo.OkMarker)
            {
                // сторож увидел update-ok; версия всё ещё старая — ждать до срока, иначе Failed
                return pastDeadline ? ReconcileAction.InstallFailed : ReconcileAction.Wait;
            }

            return guardInfo.RollbackSucceeded ? ReconcileAction.RolledBack : ReconcileAction.InstallFailed;
        }

        if (installExitCode is { } code && !InstallSuccessExitCodes.Contains(code))
        {
            return ReconcileAction.InstallFailed;
        }

        return pastDeadline ? ReconcileAction.InstallFailed : ReconcileAction.Wait;
    }

    /// <summary>
    /// Вызывать после каждого успешного опроса: сверить update-state.json с версией запущенного агента,
    /// дослать недоставленный отчёт, снять сторожа, почистить каталог updates.
    /// </summary>
    public async Task ReconcileAsync(HttpClient http, string currentVersion, CancellationToken ct)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await ReconcileCoreAsync(http, currentVersion, ct).ConfigureAwait(false);
        }
        finally
        {
            _opLock.Release();
        }
    }

    private async Task ReconcileCoreAsync(HttpClient http, string currentVersion, CancellationToken ct)
    {
        var state = LoadState();
        if (state is null)
        {
            return;
        }

        if (state.Status == UpdateStatus.Preparing)
        {
            // подготовка выполняется внутри HandleAsync; если мы здесь — процесс перезапускали
            // (при живой фоновой задаче Worker не вызывает Reconcile — см. _updateBusy;
            // _opLock сериализует прямой вызов Reconcile во время Handle)
            await FinishAsync(http, state, UpdateStatus.Failed, UpdateReason.Interrupted,
                "Подготовка обновления прервана перезапуском агента.", ct).ConfigureAwait(false);
            return;
        }

        if (state.Status != UpdateStatus.Installing)
        {
            await ProcessTerminalAsync(http, state, ct).ConfigureAwait(false);
            return;
        }

        // Linux: при Installing повторно ставим сторожа, если unit пропал после перезагрузки
        if (state.GuardArmed
            && state.RollbackPackagePath is not null
            && !OperatingSystem.IsWindows()
            && !File.Exists(UpdateGuardScripts.LinuxGuardTimerPath)
            && !File.Exists(Path.Combine(_updatesDir, UpdateGuardScripts.GuardDoneName))
            && !File.Exists(Path.Combine(_updatesDir, UpdateGuardScripts.GuardStartedName)))
        {
            var remain = state.GuardDeadlineUtc is { } dl
                ? Math.Max(1, (int)Math.Ceiling((dl - _now()).TotalMinutes))
                : state.GuardMinutes;
            var plan = new UpdateInstallPlan(
                state.Format, _dataDir, _updatesDir, _okPath,
                state.NewPackagePath ?? "", state.RollbackPackagePath, remain,
                state.RollbackPackageSha256, DefaultBootGraceMinutes, state.ToVersion);
            var rear = await _installer.ArmGuardAsync(plan, ct).ConfigureAwait(false);
            if (!rear.Ok)
            {
                _logger.LogWarning("Не удалось повторно завести сторожа после перезагрузки: {Err}", rear.Error);
            }
        }

        var guardDonePath = Path.Combine(_updatesDir, UpdateGuardScripts.GuardDoneName);
        var guardDone = File.Exists(guardDonePath);
        var guardInfo = guardDone ? GuardDoneInfo.TryParse(SafeRead(guardDonePath)) : null;
        var guardStartedPath = Path.Combine(_updatesDir, UpdateGuardScripts.GuardStartedName);
        var guardStarted = File.Exists(guardStartedPath);
        var guardStartedAt = guardStarted ? TryGetFileUtc(guardStartedPath) : null;
        var action = Decide(
            state, currentVersion, _now(), guardDone, ReadInstallExit(), guardInfo, guardStarted, guardStartedAt);
        switch (action)
        {
            case ReconcileAction.Wait:
                return;

            case ReconcileAction.Succeeded:
                // гонка: сначала проверка guard.started, потом update-ok; повторная проверка после записи
                if (File.Exists(guardStartedPath) && !File.Exists(guardDonePath))
                {
                    return;
                }

                File.WriteAllText(_okPath, state.RequestId.ToString("D"));
                if (File.Exists(guardStartedPath) && !File.Exists(guardDonePath))
                {
                    // сторож уже захватил между проверкой и записью — ждём guard.done (ok остаётся)
                    return;
                }

                state.Status = UpdateStatus.Succeeded;
                state.Reason = null;
                state.Detail = null;
                Save(state);
                _logger.LogInformation("Агент обновлён {From} → {To}", state.FromVersion, state.ToVersion);
                await ProcessTerminalAsync(http, state, ct).ConfigureAwait(false);
                return;

            case ReconcileAction.RolledBack:
                _logger.LogWarning("Сторож откатил обновление {From} → {To}", state.FromVersion, state.ToVersion);
                await FinishAsync(
                        http, state, UpdateStatus.RolledBack, UpdateReason.NoContact,
                        BuildRolledBackDetail(state, guardInfo), ct)
                    .ConfigureAwait(false);
                return;

            case ReconcileAction.InstallFailed:
                _logger.LogWarning("Обновление {From} → {To} не удалось", state.FromVersion, state.ToVersion);
                var failSummary = guardStarted && !guardDone
                    ? "Итог неизвестен: сторож не завершился в срок."
                    : BuildInstallFailedSummary(guardInfo, ReadInstallExit());
                await FinishAsync(
                        http, state, UpdateStatus.Failed, UpdateReason.InstallFailed,
                        WithRawDetail(failSummary, BuildDetail(guardInfo)), ct)
                    .ConfigureAwait(false);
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
        // Сторож захватил решение и ещё не записал guard.done — возможно, идёт msiexec /x + /i (или rpm/dpkg).
        // Снимать задачу и чистить updates нельзя (удалим guard.cmd/пакеты посреди отката → хост без агента).
        // Решение по файлам, не по тексту schtasks/systemctl (локализация Windows). Отчёт серверу — можно.
        if (GuardMayBeRunning())
        {
            if (!state.ResultReported)
            {
                var st = state.Status == UpdateStatus.RolledBack ? "RolledBack"
                    : state.Status == UpdateStatus.Succeeded ? "Installed" : "Failed";
                state.ResultReported = await TryReportAsync(http, state, st, state.Reason, state.Detail, ct)
                    .ConfigureAwait(false);
                Save(state);
            }

            return;
        }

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
            // update-ok — первой и отдельно, до чистки каталога (иначе сторож может «подтвердить» чужой цикл)
            try
            {
                File.Delete(_okPath);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                _logger.LogWarning(ex, "Удаление update-ok");
            }

            if (Directory.Exists(_updatesDir))
            {
                Directory.Delete(_updatesDir, recursive: true);
            }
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

    /// <summary>Краткая причина отката + сырой хвост через разделитель (панель показывает кратко / «Подробности»).</summary>
    private string BuildRolledBackDetail(UpdateState state, GuardDoneInfo? guardInfo)
    {
        var summary =
            $"Новая версия не вышла на связь за {state.GuardMinutes} мин — возвращена версия {state.FromVersion}.";
        return WithRawDetail(summary, BuildDetail(guardInfo));
    }

    private static string BuildInstallFailedSummary(GuardDoneInfo? guardInfo, int? installExit)
    {
        if (installExit is { } code && !InstallSuccessExitCodes.Contains(code))
        {
            return $"Установка не удалась (код {code}).";
        }

        if (guardInfo is not null && !guardInfo.RollbackSucceeded && !guardInfo.OkMarker)
        {
            // §21: в сводке для UI — русский текст; код сторожа остаётся в сыром хвосте под «Подробности»
            return guardInfo.Outcome switch
            {
                "sha_mismatch" => "Откат не выполнен: пакет для отката повреждён (не совпала контрольная сумма).",
                "uninstall_failed" => "Откат не выполнен: не удалось удалить новую версию.",
                "outcome_unknown" => "Итог неизвестен: сторож не дождался результата.",
                "rollback_failed_reinstall_ok" => "Откат не удался — переустановлена новая версия.",
                "rollback_failed_reinstall_failed" => "Откат не удался, переустановка новой версии тоже не удалась.",
                "rollback_failed" => "Откат не удался.",
                _ => "Установка не удалась (подробности — в журнале установки).",
            };
        }

        return "Установка не удалась.";
    }

    private static string WithRawDetail(string summary, string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw) || string.Equals(raw, "Лог установщика недоступен.", StringComparison.Ordinal))
        {
            return summary;
        }

        return summary + "\n---\n" + raw.Trim();
    }

    /// <summary>Хвост логов (≤ 2 КБ): журнал сторожа и установщика; секреты вида token=… скрыты.</summary>
    private string BuildDetail(GuardDoneInfo? guardInfo = null)
    {
        var sb = new StringBuilder();
        if (guardInfo is not null)
        {
            sb.Append("guard.done: outcome=").Append(guardInfo.Outcome)
                .Append(" uninstall=").Append(guardInfo.UninstallExit?.ToString() ?? "")
                .Append(" rollback=").Append(guardInfo.RollbackExit?.ToString() ?? "")
                .Append(" reinstall=").Append(guardInfo.ReinstallExit?.ToString() ?? "")
                .AppendLine();
        }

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

    /// <summary>Дольше этого сторож не живёт (Windows ExecutionTimeLimit 2 ч, Linux TimeoutStartSec ~32 мин) + запас.</summary>
    public static readonly TimeSpan GuardMaxRun = TimeSpan.FromMinutes(135);

    /// <summary>Есть guard.started, нет guard.done, и с захвата прошло меньше <see cref="GuardMaxRun"/>.</summary>
    internal bool GuardMayBeRunning()
    {
        var started = Path.Combine(_updatesDir, UpdateGuardScripts.GuardStartedName);
        var done = Path.Combine(_updatesDir, UpdateGuardScripts.GuardDoneName);
        if (!File.Exists(started) || File.Exists(done))
        {
            return false;
        }

        var at = TryGetFileUtc(started);
        if (at is null)
        {
            return true; // не прочитали время — осторожно считаем, что работает
        }

        var age = _now() - at.Value;
        // mtime из будущего (часы откатили) — не держим блок сверх разумного
        return age < GuardMaxRun && age > -TimeSpan.FromMinutes(5);
    }

    private static DateTimeOffset? TryGetFileUtc(string path)
    {
        try
        {
            return File.Exists(path) ? File.GetLastWriteTimeUtc(path) : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private static string? SafeRead(string path)
    {
        try
        {
            return File.Exists(path) ? File.ReadAllText(path) : null;
        }
        catch (IOException)
        {
            return null;
        }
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
