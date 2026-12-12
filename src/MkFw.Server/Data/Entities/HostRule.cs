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

    /// <summary>«22,80,8000-8100»; пусто для ICMP/Any.</summary>
    public string Ports { get; set; } = string.Empty;

    /// <summary>CIDR/IP через запятую или макрос @own-subnet.</summary>
    public string RemoteAddresses { get; set; } = string.Empty;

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
