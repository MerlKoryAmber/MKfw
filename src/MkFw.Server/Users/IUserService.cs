using MkFw.Server.Data.Entities;

namespace MkFw.Server.Users;

public interface IUserService
{
    Task EnsureBuiltInAdminAsync(CancellationToken cancellationToken = default);

    Task<User?> FindByLoginAsync(string login, CancellationToken cancellationToken = default);

    Task<User?> GetByIdAsync(Guid id, CancellationToken cancellationToken = default);

    Task<IReadOnlyList<User>> ListAsync(CancellationToken cancellationToken = default);

    Task<LoginAttemptResult> TryLoginAsync(string login, string password, string? sourceIp, CancellationToken cancellationToken = default);

    Task RecordLogoutAsync(string login, string? sourceIp, CancellationToken cancellationToken = default);

    Task ChangeOwnPasswordAsync(Guid userId, string currentPassword, string newPassword, string? sourceIp, CancellationToken cancellationToken = default);

    Task<User> CreateAsync(string actorLogin, UserRole actorRole, string login, string displayName, UserRole role, string initialPassword, CancellationToken cancellationToken = default);

    Task ChangeRoleAsync(string actorLogin, UserRole actorRole, Guid targetId, UserRole newRole, CancellationToken cancellationToken = default);

    Task SetDisabledAsync(string actorLogin, UserRole actorRole, Guid targetId, bool disabled, CancellationToken cancellationToken = default);

    Task ResetPasswordAsync(string actorLogin, UserRole actorRole, Guid targetId, string newPassword, bool mustChangePassword, CancellationToken cancellationToken = default);

    Task DeleteAsync(string actorLogin, UserRole actorRole, Guid targetId, CancellationToken cancellationToken = default);

    Task<bool> IsPasswordDefaultAdminAsync(User user);

    Task<bool> MustForcePasswordChangeAsync(User user, CancellationToken cancellationToken = default);

    /// <summary>Перепроверка роли AD-учётки. false — сессию нужно сбросить.</summary>
    Task<bool> RefreshAdSessionAsync(User user, CancellationToken cancellationToken = default);
}

public sealed class LoginAttemptResult
{
    public bool Succeeded { get; init; }

    public bool IsLockedOut { get; init; }

    public string ErrorMessage { get; init; } = "Неверный логин или пароль.";

    public User? User { get; init; }
}
