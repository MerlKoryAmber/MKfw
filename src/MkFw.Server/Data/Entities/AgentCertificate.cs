namespace MkFw.Server.Data.Entities;

public sealed class AgentCertificate
{
    public required string Thumbprint { get; set; }

    public Guid HostId { get; set; }

    public Host Host { get; set; } = null!;

    public required string SerialNumber { get; set; }

    public DateTimeOffset NotBeforeUtc { get; set; }

    public DateTimeOffset NotAfterUtc { get; set; }

    public DateTimeOffset IssuedAtUtc { get; set; }

    public DateTimeOffset? RevokedAtUtc { get; set; }
}
