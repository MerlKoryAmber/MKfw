namespace MkFw.Server.Data.Entities;

/// <summary>Агрегированная сетевая связь хоста. В ключевых колонках — 0 / "" вместо NULL.</summary>
public sealed class NetConnection
{
    public long Id { get; set; }

    public Guid HostId { get; set; }

    public Host? Host { get; set; }

    /// <summary>Inbound / Outbound</summary>
    public required string Direction { get; set; }

    /// <summary>TCP / UDP / …</summary>
    public required string Protocol { get; set; }

    public int LocalPort { get; set; }

    public string RemoteAddress { get; set; } = "";

    public int RemotePort { get; set; }

    public string Process { get; set; } = "";

    public long ConnCount { get; set; }

    public DateTimeOffset FirstSeenUtc { get; set; }

    public DateTimeOffset LastSeenUtc { get; set; }
}
