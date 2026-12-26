namespace MkFw.Contracts.Agent;

public sealed class PollResponse
{
    public required int PollIntervalSeconds { get; init; }

    public required int JitterPercent { get; init; }

    public required bool RenewCertificate { get; init; }

    public required string Mode { get; init; }

    /// <summary>Сервер не знает такой rulesHash/portsHash — нужен POST /api/agent/state.</summary>
    public bool SendState { get; init; }

    /// <summary>Эффективно для хоста: общий переключатель ∧ переопределение хоста.</summary>
    public bool NetStatsEnabled { get; init; }

    public int NetStatsBatchIntervalMinutes { get; init; }

    public int NetStatsMaxPerBatch { get; init; }

    public int NetStatsAgentBufferMb { get; init; }

    /// <summary>Версия желаемого состояния; 0 — не применять.</summary>
    public long DesiredVersion { get; init; }

    /// <summary>Снять все правила MK FW на хосте (кнопка панели).</summary>
    public bool ClearRules { get; init; }

    /// <summary>Хост зарегистрирован, но администратор ещё не подтвердил — политики и статистика не выдаются.</summary>
    public bool AwaitingApproval { get; init; }

    /// <summary>Интервал записи в журнал ожидания подтверждения (мин). 0 — не задано.</summary>
    public int ApprovalLogIntervalMinutes { get; init; }

    /// <summary>Поручение обновиться; null — обновлять нечего. Старые агенты поле игнорируют.</summary>
    public AgentUpdateDto? AgentUpdate { get; init; }

    /// <summary>Что делать при расхождении (<see cref="DriftActions"/>). Эффективно для хоста.</summary>
    public string? DriftAction { get; init; }

    /// <summary>То же, пока связи с сервером нет.</summary>
    public string? DriftOfflineAction { get; init; }

    /// <summary>Как часто агент сверяет правила, с. 0 — сервер не умеет.</summary>
    public int DriftCheckSeconds { get; init; }

    /// <summary>Поручение «Вернуть» подтверждённый набор; null — нет.</summary>
    public Guid? RestoreRequestId { get; init; }
}

