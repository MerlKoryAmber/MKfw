namespace MkFw.Server.Data.Entities;

public sealed class HostRule
{
    public Guid Id { get; set; }

    public Guid HostId { get; set; }

    public Host? Host { get; set; }

    public int Order { get; set; }

    public HostRuleDirection Direction { get; set; }

    public HostRuleAction Action { get; set; }

    public HostRuleProtocol Protocol { get; set; }

    /// <summary>«22,80,8000-8100»; пусто для ICMP/Any или при ServiceObjectId.</summary>
    public string Ports { get; set; } = string.Empty;

    /// <summary>CIDR/IP через запятую или макрос @own-subnet; пусто при AddressObjectId.</summary>
    public string RemoteAddresses { get; set; } = string.Empty;

    public Guid? ServiceObjectId { get; set; }

    public NetObject? ServiceObject { get; set; }

    public Guid? AddressObjectId { get; set; }

    public NetObject? AddressObject { get; set; }

    public string? Comment { get; set; }

    public bool Enabled { get; set; } = true;

    public string CreatedBy { get; set; } = string.Empty;

    public DateTimeOffset CreatedAtUtc { get; set; }

    public string? UpdatedBy { get; set; }

    public DateTimeOffset? UpdatedAtUtc { get; set; }
}

public enum HostRuleDirection
{
    In,
    Out,
}

public enum HostRuleAction
{
    Allow,
    Deny,
}

public enum HostRuleProtocol
{
    Tcp,
    Udp,
    Icmp,
    Any,
}

public enum InboundDefault
{
    AsIs,
    DenyOwnSubnet,
    DenyEverywhere,
}

/// <summary>Три состояния переключателя «правила карточки» на группе.</summary>
public enum HostRulesEnabledMode
{
    /// <summary>Как в общих настройках (policy.host_rules_enabled).</summary>
    Inherit = 0,
    Include = 1,
    Exclude = 2,
}

public enum ApplyStatus
{
    None,
    Pending,
    Applied,
    RolledBack,
    Rejected,
    /// <summary>Запрошено снятие всех правил MK FW.</summary>
    PendingClear,
    /// <summary>Правила MK FW сняты, хост в наблюдении.</summary>
    Cleared,
}
