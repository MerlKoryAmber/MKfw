namespace MkFw.Server.Data.Entities;

public sealed class Host
{
    public Guid Id { get; set; }

    public required string MachineId { get; set; }

    public required string Hostname { get; set; }

    public OsFamily OsFamily { get; set; }

    public required string OsName { get; set; }

    public required string OsVersion { get; set; }

    /// <summary>JSON-массив строк IP.</summary>
    public required string IpAddresses { get; set; }

    public required string AgentVersion { get; set; }

    public HostMode Mode { get; set; } = HostMode.MonitorOnly;

    /// <summary>
    /// true — Mode берётся из групп/умолчания (Host.Mode хранит последнее явное;
    /// эффективный Mode считает EffectiveHostConfigService).
    /// </summary>
    public bool ModeInherited { get; set; }

    public InboundDefault InboundDefault { get; set; } = InboundDefault.AsIs;

    /// <summary>true — InboundDefault из групп/политик, не с карточки.</summary>
    public bool InboundDefaultInherited { get; set; }

    public long DesiredVersion { get; set; }

    public string? DesiredHash { get; set; }

    public long AppliedVersion { get; set; }

    public ApplyStatus ApplyStatus { get; set; } = ApplyStatus.None;

    public string? ApplyError { get; set; }

    /// <summary>null — как в группе / общих настройках.</summary>
    public DriftAction? DriftAction { get; set; }

    /// <summary>null — как в группе / общих настройках.</summary>
    public DriftOfflineAction? DriftOfflineAction { get; set; }

    public DriftState DriftState { get; set; } = DriftState.None;

    public DateTimeOffset? DriftSinceUtc { get; set; }

    /// <summary>Список отличий (<see cref="Agents.Apply.DriftDetails"/>), JSON.</summary>
    public string? DriftJson { get; set; }

    /// <summary>Поручение «Вернуть», пока агент его не выполнил.</summary>
    public Guid? RestoreRequestId { get; set; }

    public string? Comment { get; set; }

    public DateTimeOffset EnrolledAtUtc { get; set; }

    public ApprovalState ApprovalState { get; set; } = ApprovalState.Approved;

    public Guid? EnrollTokenId { get; set; }

    public EnrollToken? EnrollToken { get; set; }

    /// <summary>Маркер конкурентности принятия заявки (не last-writer-wins).</summary>
    public int ApprovalRevision { get; set; }

    public DateTimeOffset? LastSeenAtUtc { get; set; }

    public bool IsRevoked { get; set; }

    public DateTimeOffset? RevokedAtUtc { get; set; }

    public string? RevokedBy { get; set; }

    public bool DuplicateSuspected { get; set; }

    /// <summary>Переопределение сбора статистики сети: Как в настройках / Вкл / Выкл.</summary>
    public NetStatsOverride NetStatsOverride { get; set; } = NetStatsOverride.Inherit;

    public NetStatsCollectorStatus NetStatsStatus { get; set; } = NetStatsCollectorStatus.Unknown;

    public string? NetStatsStatusReason { get; set; }

    /// <summary>msi | rpm | deb — последний известный формат пакета с опроса.</summary>
    public string? PackageFormat { get; set; }

    public Guid? UpdateRequestId { get; set; }

    public string? UpdateTargetVersion { get; set; }

    public bool UpdateAllowNoRollback { get; set; }

    public HostUpdateStatus UpdateStatus { get; set; } = HostUpdateStatus.None;

    public string? UpdateReason { get; set; }

    public string? UpdateDetail { get; set; }

    public DateTimeOffset? UpdateRequestedAtUtc { get; set; }

    public DateTimeOffset? UpdateFinishedAtUtc { get; set; }

    public List<AgentCertificate> Certificates { get; set; } = [];

    public HostState? State { get; set; }

    public List<NetConnection> NetConnections { get; set; } = [];

    public List<HostRule> Rules { get; set; } = [];

    public List<HostTag> Tags { get; set; } = [];

    public List<HostGroupMember> GroupMemberships { get; set; } = [];

    public HostDesiredState? DesiredState { get; set; }
}

