namespace MkFw.Server.Data.Entities;

public sealed class EnrollToken
{
    public Guid Id { get; set; }

    public EnrollTokenKind Kind { get; set; }

    /// <summary>SHA-256 (hex, нижний регистр) от сырого токена.</summary>
    public required string TokenHash { get; set; }

    /// <summary>Зашифрованный сырой токен (Data Protection) для сборки пакетов. У старых — null.</summary>
    public string? TokenProtected { get; set; }

    public required string Name { get; set; }

    public required string CreatedBy { get; set; }

    public DateTimeOffset CreatedAtUtc { get; set; }

    public DateTimeOffset ExpiresAtUtc { get; set; }

    public int MaxUses { get; set; }

    public int UsedCount { get; set; }

    public DateTimeOffset? LastUsedAtUtc { get; set; }

    public DateTimeOffset? RevokedAtUtc { get; set; }
}
