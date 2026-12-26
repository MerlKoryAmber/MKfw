namespace MkFw.Server.Data.Entities;

public sealed class HostGroup
{
    public Guid Id { get; set; }

    public required string Name { get; set; }

    public string? Description { get; set; }

    /// <summary>Меньше — выше приоритет при переопределениях.</summary>
    public int Order { get; set; }

    /// <summary>Фильтр по ОС: null = любая.</summary>
    public OsFamily? OsFilter { get; set; }

    /// <summary>null = не задано (наследование дальше).</summary>
    public HostMode? Mode { get; set; }

    public InboundDefault? InboundDefault { get; set; }

    /// <summary>null = не задано; иначе Enabled/Disabled (Inherit на группе не храним).</summary>
    public NetStatsOverride? NetStatsOverride { get; set; }

    /// <summary>
    /// Правила из карточки хоста: null = как в общих настройках;
    /// true = учитывать; false = не учитывать.
    /// </summary>
    public bool? HostRulesEnabled { get; set; }

    /// <summary>null = не задано.</summary>
    public DriftAction? DriftAction { get; set; }

    /// <summary>null = не задано.</summary>
    public DriftOfflineAction? DriftOfflineAction { get; set; }

    public DateTimeOffset CreatedAtUtc { get; set; }

    public string CreatedBy { get; set; } = string.Empty;

    public DateTimeOffset? UpdatedAtUtc { get; set; }

    public string? UpdatedBy { get; set; }

    public List<HostGroupMember> Members { get; set; } = [];

    public List<HostGroupTag> Tags { get; set; } = [];

    public List<PolicyAssignment> PolicyAssignments { get; set; } = [];
}

/// <summary>Статическое членство хоста в группе.</summary>
public sealed class HostGroupMember
{
    public Guid HostGroupId { get; set; }

    public HostGroup? HostGroup { get; set; }

    public Guid HostId { get; set; }

    public Host? Host { get; set; }
}

/// <summary>Членство по тегу (любой из тегов группы).</summary>
public sealed class HostGroupTag
{
    public Guid HostGroupId { get; set; }

    public HostGroup? HostGroup { get; set; }

    /// <summary>Нормализованный тег (trim + lower) для сравнения.</summary>
    public required string TagNormalized { get; set; }

    /// <summary>Отображаемое написание как ввели.</summary>
    public required string TagDisplay { get; set; }
}
