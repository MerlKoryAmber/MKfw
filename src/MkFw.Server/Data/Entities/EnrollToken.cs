namespace MkFw.Server.Data.Entities;

public sealed class EnrollToken
{
    public Guid Id { get; set; }

    public EnrollTokenKind Kind { get; set; }

    /// <summary>SHA-256 (hex, нижний регистр) от сырого токена. Сам токен не хранится.</summary>
    public required string TokenHash { get; set; }

    public required string Name { get; set; }

    public required string CreatedBy { get; set; }

    public DateTimeOffset CreatedAtUtc { get; set; }

    public DateTimeOffset ExpiresAtUtc { get; set; }

    public int MaxUses { get; set; }

    public int UsedCount { get; set; }

    public DateTimeOffset? LastUsedAtUtc { get; set; }

    public DateTimeOffset? RevokedAtUtc { get; set; }
}
