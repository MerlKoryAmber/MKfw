using MkFw.Contracts.Agent;
using MkFw.Contracts.Apply;

namespace MkFw.Agent.Apply;

/// <summary>
/// Расхождения правил на хосте (ADR-0009): сверка, возврат по настройке сервера, память о событиях без связи.
/// Не потокобезопасен: вызывать под тем же замком, что и применение.
/// </summary>
public sealed class DriftMonitor
{
    /// <summary>Повтор уже отправленного события ждёт столько, копясь в счётчике: иначе спор двух программ завалит журнал.</summary>
    public static readonly TimeSpan RepeatEvery = TimeSpan.FromHours(1);

    private readonly IHostApplier _applier;
    private readonly Func<ServerAccessGuard.ServerEndpoint> _server;
    private readonly DriftStore _store;
    private readonly Func<DateTimeOffset> _now;
    private readonly ILogger? _logger;
    private readonly DriftMemory _memory;
    private DriftCheck? _last;
    private string? _lastError;
    private string? _delivered;

    public DriftMonitor(
        IHostApplier applier,
        Func<ServerAccessGuard.ServerEndpoint> server,
        string dataDir,
        ILogger? logger = null,
        Func<DateTimeOffset>? now = null)
    {
        _applier = applier;
        _server = server;
        _store = new DriftStore(dataDir);
        _memory = _store.Load();
        _logger = logger;
        _now = now ?? (() => DateTimeOffset.UtcNow);
    }

    public TimeSpan CheckEvery => TimeSpan.FromSeconds(Math.Clamp(_memory.CheckSeconds, 30, 3600));

    /// <summary>
    /// Старт агента: набор встаёт всегда. Пропажу запоминаем, если правила должны были дожить до старта:
    /// таблица nft при перезагрузке исчезает сама, фильтры WFP — нет.
    /// </summary>
    public void Start(string? bootId)
    {
        var lostSameBoot = bootId is null || bootId == _memory.BootId;
        var before = _applier.Check();
        _applier.RestoreAtStartup();
        if (before is { State: DriftStates.Drift } && lostSameBoot)
        {
            if (_memory.State != DriftStates.Drift || _memory.Fingerprint != before.Fingerprint)
            {
                Record(DriftEventKinds.Removed, before, offline: false);
            }

            if (_applier.Check()?.State == DriftStates.Ok)
            {
                Record(DriftEventKinds.Restored, before, offline: false, "при запуске агента");
            }
        }

        _memory.State = DriftStates.Ok;
        _memory.Fingerprint = string.Empty;
        _memory.SinceUtc = null;
        _memory.BootId = bootId;
        _store.Save(_memory);
    }

    public void ApplySettings(PollResponse poll)
    {
        ArgumentNullException.ThrowIfNull(poll);
        if (poll.DriftCheckSeconds <= 0)
        {
            return; // сервер старше агента — остаётся последнее известное
        }

        var action = poll.DriftAction == DriftActions.Restore ? DriftActions.Restore : DriftActions.Mark;
        var offline = poll.DriftOfflineAction is DriftActions.Restore or DriftActions.Mark ? poll.DriftOfflineAction : DriftActions.Same;
        if ((action, offline, poll.DriftCheckSeconds) == (_memory.Action, _memory.OfflineAction, _memory.CheckSeconds))
        {
            return;
        }

        (_memory.Action, _memory.OfflineAction, _memory.CheckSeconds) = (action, offline, poll.DriftCheckSeconds);
        _store.Save(_memory);
    }

    /// <summary>Откат вернул прежний набор: расхождение закрыл он, а не кто-то на хосте.</summary>
    public void RolledBack()
    {
        _memory.State = DriftStates.Ok;
        _memory.Fingerprint = string.Empty;
        _memory.SinceUtc = null;
    }

    /// <summary>Одна сверка; возвращает правила, если так велит настройка.</summary>
    public void Tick(bool online)
    {
        var action = online || _memory.OfflineAction == DriftActions.Same ? _memory.Action : _memory.OfflineAction;
        Observe(offline: !online, restore: action == DriftActions.Restore);
    }

    /// <summary>Поручение «Вернуть» из панели.</summary>
    public void RestoreByRequest() => Observe(offline: false, restore: true, "по команде из панели");

    private void Observe(bool offline, bool restore, string? detail = null)
    {
        var check = _applier.Check();
        if (check is null)
        {
            if (detail is not null)
            {
                // поручение нельзя закрыть молча: в панели должна остаться причина
                _last = new DriftCheck(DriftStates.Error, _memory.Version)
                {
                    Error = "Вернуть нельзя: на хосте не завершён откат прошлого применения. Агент повторит откат сам.",
                };
            }

            return;
        }

        _lastError = null;
        if (check.State == DriftStates.Drift)
        {
            if (_memory.State != DriftStates.Drift || _memory.Fingerprint != check.Fingerprint)
            {
                Record(DriftEventKinds.Removed, check, offline);
            }

            if (restore)
            {
                var outcome = _applier.RestoreConfirmed(_server());
                var after = outcome?.Status == nameof(ApplyResultStatus.Applied) ? _applier.Check() : null;
                if (after?.State == DriftStates.Ok)
                {
                    Record(DriftEventKinds.Restored, check, offline, detail);
                    check = after;
                }
                else
                {
                    _lastError = outcome?.ErrorRu ?? "набор записан, но на хосте по-прежнему другой";
                    Record(DriftEventKinds.RestoreFailed, check, offline, _lastError);
                }
            }
        }
        else if (check.State == DriftStates.Ok && _memory.State == DriftStates.Drift && _memory.Version == check.Version)
        {
            Record(DriftEventKinds.Resolved, check, offline);
        }

        _last = check;
        if (check.State == DriftStates.Error)
        {
            return; // прочитать не вышло — это не «правила на месте» и не новое расхождение
        }

        _memory.Version = check.Version;
        if (_memory.State != check.State || _memory.Fingerprint != check.Fingerprint)
        {
            _memory.State = check.State;
            _memory.Fingerprint = check.Fingerprint;
            _memory.SinceUtc = check.State == DriftStates.Drift ? _now() : null;
        }

        _store.SaveIfChanged(_memory);
    }

    /// <summary>null — серверу нечего сообщать: с прошлой отправки ничего не изменилось.</summary>
    public DriftReportRequest? BuildReport(Guid? restoreRequestId)
    {
        if (_last is null)
        {
            return null;
        }

        var events = Ready();
        if (events.Count == 0 && restoreRequestId is null && StateKey() == _delivered)
        {
            return null;
        }

        return new DriftReportRequest
        {
            Version = _last.Version,
            State = _last.State,
            SinceUtc = _memory.SinceUtc,
            Missing = _last.Missing.Take(DriftReportRequest.MaxRules).ToList(),
            MissingCount = _last.Missing.Count,
            Extra = _last.Extra.Take(DriftReportRequest.MaxRules).ToList(),
            ExtraCount = _last.Extra.Count,
            Note = _last.Note,
            Error = _last.Error ?? _lastError,
            RestoreRequestId = restoreRequestId,
            Events = events.Select(e => e.ToDto()).ToList(),
        };
    }

    /// <summary>Сервер принял последний отчёт.</summary>
    public void Delivered()
    {
        _delivered = StateKey();
        var now = _now();
        foreach (var e in Ready())
        {
            _memory.Events.Remove(e);
            _memory.Sent[e.Key] = now;
        }

        foreach (var old in _memory.Sent.Where(s => !Recent(s.Value)).Select(s => s.Key).ToList())
        {
            _memory.Sent.Remove(old);
        }

        _store.SaveIfChanged(_memory);
    }

    private List<DriftMemory.Event> Ready() =>
        _memory.Events.Where(e => !_memory.Sent.TryGetValue(e.Key, out var at) || !Recent(at)).ToList();

    private bool Recent(DateTimeOffset at) => (_now() - at).Duration() < RepeatEvery;

    private string StateKey() => $"{_last?.State}|{_last?.Version}|{_last?.Fingerprint}|{_last?.Error}|{_lastError}";

    private void Record(string kind, DriftCheck check, bool offline, string? detail = null)
    {
        var now = _now();
        var key = $"{kind}|{check.Fingerprint}|{offline}|{(kind == DriftEventKinds.RestoreFailed ? detail : null)}";
        var same = _memory.Events.LastOrDefault(e => e.Key == key);
        if (same is not null)
        {
            same.Count++;
            same.LastAtUtc = now;
            return;
        }

        _logger?.LogWarning(
            "Правила MK FW: {Kind}, нет {Missing}, лишних {Extra}. {Detail}",
            kind, check.Missing.Count, check.Extra.Count, detail ?? check.Note ?? "");
        _memory.Events.Add(new DriftMemory.Event
        {
            Key = key,
            Kind = kind,
            FirstAtUtc = now,
            LastAtUtc = now,
            Count = 1,
            Offline = offline,
            Missing = check.Missing.Count,
            Extra = check.Extra.Count,
            Detail = detail ?? check.Note,
        });
        if (_memory.Events.Count > DriftReportRequest.MaxEvents)
        {
            _memory.Events.RemoveAt(0);
        }
    }
}
