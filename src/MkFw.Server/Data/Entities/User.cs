namespace MkFw.Server.Data.Entities;

public sealed class User
{
    public Guid Id { get; set; }

    public required string Login { get; set; }

    public required string DisplayName { get; set; }

    public required string PasswordHash { get; set; }

    public UserRole Role { get; set; }

    public bool IsBuiltIn { get; set; }

    public bool MustChangePassword { get; set; }

    public bool IsDisabled { get; set; }

    public DateTimeOffset CreatedAtUtc { get; set; }

    public DateTimeOffset? LastLoginAtUtc { get; set; }

    public int FailedAttempts { get; set; }

    public DateTimeOffset? LockedUntilUtc { get; set; }
}
