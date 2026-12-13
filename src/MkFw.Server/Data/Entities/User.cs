namespace MkFw.Server.Data.Entities;

public sealed class User
{
    public Guid Id { get; set; }

    public required string Login { get; set; }

    public required string DisplayName { get; set; }

    /// <summary>Для AD — неиспользуемый маркер (пароль не хранится).</summary>
    public required string PasswordHash { get; set; }

    public UserRole Role { get; set; }

    public UserAuthSource AuthSource { get; set; } = UserAuthSource.Local;

    /// <summary>DN пользователя в AD (если источник ActiveDirectory).</summary>
    public string? AdUserDn { get; set; }

    /// <summary>objectSid учётки AD — единственная связь «запись панели ↔ AD».</summary>
    public string? AdObjectSid { get; set; }

    /// <summary>Группа AD, давшая текущую роль (для аудита/подсказки).</summary>
    public string? AdMappedGroup { get; set; }

    public bool IsBuiltIn { get; set; }

    public bool MustChangePassword { get; set; }

    public bool IsDisabled { get; set; }

    public DateTimeOffset CreatedAtUtc { get; set; }

    public DateTimeOffset? LastLoginAtUtc { get; set; }

    public int FailedAttempts { get; set; }

    public DateTimeOffset? LockedUntilUtc { get; set; }
}
