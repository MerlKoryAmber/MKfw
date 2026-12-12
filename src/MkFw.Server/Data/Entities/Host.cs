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

    public string? Comment { get; set; }

    public DateTimeOffset EnrolledAtUtc { get; set; }

    public DateTimeOffset? LastSeenAtUtc { get; set; }

    public bool IsRevoked { get; set; }

    public DateTimeOffset? RevokedAtUtc { get; set; }

    public string? RevokedBy { get; set; }

    public bool DuplicateSuspected { get; set; }

    public List<AgentCertificate> Certificates { get; set; } = [];
}
