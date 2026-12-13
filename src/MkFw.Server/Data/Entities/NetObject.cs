namespace MkFw.Server.Data.Entities;

public enum NetObjectKind
{
    Addresses = 0,
    Service = 1,
}

/// <summary>Именованный объект: адреса/подсети или сервис (протокол+порты).</summary>
public sealed class NetObject
{
    public Guid Id { get; set; }

    public required string Name { get; set; }

    public NetObjectKind Kind { get; set; }

    /// <summary>
    /// Addresses: CIDR/IP через запятую.
    /// Service: «tcp:80,443» / «udp:53» / «icmp:» / «any:».
    /// </summary>
    public required string Value { get; set; }

    public string? Description { get; set; }

    public DateTimeOffset CreatedAtUtc { get; set; }

    public string CreatedBy { get; set; } = string.Empty;

    public DateTimeOffset? UpdatedAtUtc { get; set; }

    public string? UpdatedBy { get; set; }
}
