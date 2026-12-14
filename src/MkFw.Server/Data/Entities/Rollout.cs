namespace MkFw.Server.Data.Entities;

public enum RolloutStatus
{
    Running,
    WaitingApproval,
    Paused,
    Completed,
    Cancelled,
}

public enum RolloutHostStatus
{
    Queued,
    Sent,
    Applied,
    Failed,
    TimedOut,
    Skipped,
    Superseded,
    /// <summary>Обновление агента: сторож вернул прежнюю версию (не сбой установщика).</summary>
    RolledBack,
}

public enum RolloutKind
{
    Policy,
    AgentUpdate,
}

public sealed class Rollout
{
    public Guid Id { get; set; }

    public RolloutKind Kind { get; set; } = RolloutKind.Policy;

    /// <summary>Для Kind=Policy; для AgentUpdate — null.</summary>
    public Guid? PolicyId { get; set; }

    public string PolicyName { get; set; } = string.Empty;

    /// <summary>Снимок содержимого политики (или маркер версии агента для AgentUpdate).</summary>
    public string PolicyHash { get; set; } = string.Empty;

    /// <summary>Целевая версия агента (Kind=AgentUpdate).</summary>
    public string? TargetAgentVersion { get; set; }

    public int BatchSize { get; set; }

    /// <summary>true после «Продолжить» из ожидания пробных — порции можно слать.</summary>
    public bool AfterPilotsApproved { get; set; }

    public RolloutStatus Status { get; set; } = RolloutStatus.Running;

    public string? PauseReason { get; set; }

    public string CreatedBy { get; set; } = string.Empty;

    /// <summary>Кто последний нажал «Продолжить»/«Повторить» (отправка, если автор лишился права).</summary>
    public string? LastActor { get; set; }

    /// <summary>Маркер конкурентности: инкремент при каждом сохранении выкатки.</summary>
    public long Revision { get; set; }

    public DateTimeOffset CreatedAtUtc { get; set; }

    public DateTimeOffset? FinishedAtUtc { get; set; }

    public List<RolloutHost> Hosts { get; set; } = [];
}

public sealed class RolloutHost
{
    public Guid Id { get; set; }

    public Guid RolloutId { get; set; }

    public Rollout? Rollout { get; set; }

    /// <summary>null после удаления хоста (FK SetNull); имя — в HostName.</summary>
    public Guid? HostId { get; set; }

    public Host? Host { get; set; }

    /// <summary>Снимок имени на момент запуска выкатки (история после удаления хоста).</summary>
    public string HostName { get; set; } = string.Empty;

    /// <summary>0 = пробные, 1..k = порции.</summary>
    public int Stage { get; set; }

    public RolloutHostStatus Status { get; set; } = RolloutHostStatus.Queued;

    public long RequestedVersion { get; set; }

    public DateTimeOffset? SentAtUtc { get; set; }

    public DateTimeOffset? FinishedAtUtc { get; set; }

    public string? Error { get; set; }
}
