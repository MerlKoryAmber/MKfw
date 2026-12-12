namespace MkFw.Server.Data.Entities;

/// <summary>Замороженный желаемый набор на момент «Применить» (агенту — он, не перекомпиляция из живой БД).</summary>
public sealed class HostDesiredState
{
    public Guid HostId { get; set; }

    public long Version { get; set; }

    public required string Hash { get; set; }

    /// <summary>JSON DesiredStateDto.Rules.</summary>
    public required string RulesJson { get; set; }

    public int ConfirmWindowSeconds { get; set; }

    public DateTimeOffset CreatedAtUtc { get; set; }

    public Host? Host { get; set; }
}
