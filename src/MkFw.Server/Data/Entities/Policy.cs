namespace MkFw.Server.Data.Entities;

public sealed class Policy
{
    public Guid Id { get; set; }

    public required string Name { get; set; }

    public string? Description { get; set; }

    /// <summary>null = политика не задаёт входящие по умолчанию.</summary>
    public InboundDefault? InboundDefault { get; set; }

    public bool Enabled { get; set; } = true;

    /// <summary>Растёт при изменении правил/полей политики.</summary>
    public long Version { get; set; } = 1;

    public DateTimeOffset CreatedAtUtc { get; set; }

    public string CreatedBy { get; set; } = string.Empty;

    public DateTimeOffset? UpdatedAtUtc { get; set; }

    public string? UpdatedBy { get; set; }

    public List<PolicyRule> Rules { get; set; } = [];

    public List<PolicyAssignment> Assignments { get; set; } = [];
}

public sealed class PolicyRule
{
    public Guid Id { get; set; }

    public Guid PolicyId { get; set; }

    public Policy? Policy { get; set; }

    public int Order { get; set; }

    public HostRuleDirection Direction { get; set; }

    public HostRuleAction Action { get; set; }

    public HostRuleProtocol Protocol { get; set; }

    /// <summary>Порты вручную; пусто если задан ServiceObjectId.</summary>
    public string Ports { get; set; } = string.Empty;

    /// <summary>Адреса вручную; пусто если задан AddressObjectId.</summary>
    public string RemoteAddresses { get; set; } = string.Empty;

    public Guid? ServiceObjectId { get; set; }

    public NetObject? ServiceObject { get; set; }

    public Guid? AddressObjectId { get; set; }

    public NetObject? AddressObject { get; set; }

    public string? Comment { get; set; }

    public bool Enabled { get; set; } = true;
}

public sealed class PolicyAssignment
{
    public Guid PolicyId { get; set; }

    public Policy? Policy { get; set; }

    public Guid HostGroupId { get; set; }

    public HostGroup? HostGroup { get; set; }

    public bool Enabled { get; set; } = true;
}
