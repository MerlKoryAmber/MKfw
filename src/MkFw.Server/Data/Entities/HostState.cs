namespace MkFw.Server.Data.Entities;

/// <summary>Последний снимок правил и слушающих портов хоста.</summary>
public sealed class HostState
{
    public Guid HostId { get; set; }

    public Host? Host { get; set; }

    public required string Backend { get; set; }

    public required string RulesJson { get; set; }

    public required string RulesHash { get; set; }

    public required string PortsJson { get; set; }

    public required string PortsHash { get; set; }

    public DateTimeOffset CollectedAtUtc { get; set; }

    public DateTimeOffset ReceivedAtUtc { get; set; }
}
