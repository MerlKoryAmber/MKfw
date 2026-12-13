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
}

public sealed class Rollout
{
    public Guid Id { get; set; }

    public Guid PolicyId { get; set; }

    public string PolicyName { get; set; } = string.Empty;

    /// <summary>Снимок содержимого политики (правила + назначения) на запуске.</summary>
    public string PolicyHash { get; set; } = string.Empty;

    public int BatchSize { get; set; }

    /// <summary>true после «Продолжить» из ожидания пробных — порции можно слать.</summary>
    public bool AfterPilotsApproved { get; set; }

    public RolloutStatus Status { get; set; } = RolloutStatus.Running;

    public string? PauseReason { get; set; }

    public string CreatedBy { get; set; } = string.Empty;

    public DateTimeOffset CreatedAtUtc { get; set; }

    public DateTimeOffset? FinishedAtUtc { get; set; }

    public List<RolloutHost> Hosts { get; set; } = [];
}

public sealed class RolloutHost
{
    public Guid Id { get; set; }

    public Guid RolloutId { get; set; }

    public Rollout? Rollout { get; set; }

    public Guid HostId { get; set; }

    public Host? Host { get; set; }

    /// <summary>0 = пробные, 1..k = порции.</summary>
    public int Stage { get; set; }

    public RolloutHostStatus Status { get; set; } = RolloutHostStatus.Queued;

    public long RequestedVersion { get; set; }

    public DateTimeOffset? SentAtUtc { get; set; }

    public DateTimeOffset? FinishedAtUtc { get; set; }

    public string? Error { get; set; }
}
