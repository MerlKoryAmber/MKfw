namespace MkFw.Server.Data.Entities;

public sealed class AuditEntry
{
    public long Id { get; set; }

    public DateTimeOffset TimeUtc { get; set; }

    public required string Actor { get; set; }

    public required string Action { get; set; }

    public string? Target { get; set; }

    public string? Before { get; set; }

    public string? After { get; set; }

    public string? SourceIp { get; set; }
}
