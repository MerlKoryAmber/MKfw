using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using MkFw.Server.Audit;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;
using MkFw.Server.Settings;

namespace MkFw.Server.Users;

public sealed class UserService(
    MkFwDbContext db,
    IPasswordHasher<User> passwordHasher,
    ISettingsService settings,
    IAuditService audit) : IUserService
{
    public const string BuiltInAdminLogin = "admin";
    public const string BuiltInAdminPassword = "admin";

    private static readonly string GenericLoginError = "Неверный логин или пароль.";

    public async Task EnsureBuiltInAdminAsync(CancellationToken cancellationToken = default)
    {
        if (await db.Users.AnyAsync(cancellationToken).ConfigureAwait(false))
        {
            return;
        }

        var admin = new User
        {
            Id = Guid.NewGuid(),
            Login = BuiltInAdminLogin,
            DisplayName = "Администратор",
            Role = UserRole.Admin,
            IsBuiltIn = true,
            MustChangePassword = false,
            IsDisabled = false,
            CreatedAtUtc = DateTimeOffset.UtcNow,
            FailedAttempts = 0,
            PasswordHash = string.Empty,
        };
        admin.PasswordHash = passwordHasher.HashPassword(admin, BuiltInAdminPassword);
        db.Users.Add(admin);
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
    }

    public Task<User?> FindByLoginAsync(string login, CancellationToken cancellationToken = default)
    {
        var normalized = NormalizeLogin(login);
        return db.Users.FirstOrDefaultAsync(x => x.Login.ToLower() == normalized, cancellationToken);
    }

    public Task<User?> GetByIdAsync(Guid id, CancellationToken cancellationToken = default) =>
        db.Users.FirstOrDefaultAsync(x => x.Id == id, cancellationToken);

    public async Task<IReadOnlyList<User>> ListAsync(CancellationToken cancellationToken = default) =>
        await db.Users.AsNoTracking().OrderBy(x => x.Login).ToListAsync(cancellationToken).ConfigureAwait(false);

    public async Task<LoginAttemptResult> TryLoginAsync(
        string login,
        string password,
        string? sourceIp,
        CancellationToken cancellationToken = default)
    {
        var user = await FindByLoginAsync(login, cancellationToken).ConfigureAwait(false);
        if (user is null)
        {
            await audit.WriteAsync("система", AuditActions.LoginFailure, login, after: "пользователь не найден", sourceIp: sourceIp, cancellationToken: cancellationToken)
                .ConfigureAwait(false);
            return new LoginAttemptResult { Succeeded = false, ErrorMessage = GenericLoginError };
        }

        if (user.IsDisabled)
        {
            await audit.WriteAsync(user.Login, AuditActions.LoginFailure, user.Login, after: "учётная запись отключена", sourceIp: sourceIp, cancellationToken: cancellationToken)
                .ConfigureAwait(false);
            return new LoginAttemptResult { Succeeded = false, ErrorMessage = GenericLoginError };
        }

        if (user.LockedUntilUtc is not null && user.LockedUntilUtc > DateTimeOffset.UtcNow)
        {
            await audit.WriteAsync(user.Login, AuditActions.LoginFailure, user.Login, after: "учётная запись заблокирована", sourceIp: sourceIp, cancellationToken: cancellationToken)
                .ConfigureAwait(false);
            return new LoginAttemptResult
            {
                Succeeded = false,
                IsLockedOut = true,
                ErrorMessage = "Учётная запись временно заблокирована. Попробуйте позже.",
            };
        }

        var verify = passwordHasher.VerifyHashedPassword(user, user.PasswordHash, password);
        if (verify == PasswordVerificationResult.Failed)
        {
            var maxFailed = await settings.GetIntAsync(SettingRegistry.PanelLoginMaxFailedKey, cancellationToken).ConfigureAwait(false);
            var lockoutMinutes = await settings.GetIntAsync(SettingRegistry.PanelLoginLockoutMinutesKey, cancellationToken).ConfigureAwait(false);

            user.FailedAttempts += 1;
            var locked = false;
            if (user.FailedAttempts >= maxFailed)
            {
                user.LockedUntilUtc = DateTimeOffset.UtcNow.AddMinutes(lockoutMinutes);
                user.FailedAttempts = 0;
                locked = true;
            }

            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
            await audit.WriteAsync(user.Login, AuditActions.LoginFailure, user.Login, after: "неверный пароль", sourceIp: sourceIp, cancellationToken: cancellationToken)
                .ConfigureAwait(false);
            if (locked)
            {
                await audit.WriteAsync(user.Login, AuditActions.LoginLockout, user.Login,
                        after: $"до {user.LockedUntilUtc:u}", sourceIp: sourceIp, cancellationToken: cancellationToken)
                    .ConfigureAwait(false);
            }

            return new LoginAttemptResult
            {
                Succeeded = false,
                IsLockedOut = locked,
                ErrorMessage = locked
                    ? "Учётная запись временно заблокирована. Попробуйте позже."
                    : GenericLoginError,
            };
        }

        if (verify == PasswordVerificationResult.SuccessRehashNeeded)
        {
            user.PasswordHash = passwordHasher.HashPassword(user, password);
        }

        user.FailedAttempts = 0;
        user.LockedUntilUtc = null;
        user.LastLoginAtUtc = DateTimeOffset.UtcNow;
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        await audit.WriteAsync(user.Login, AuditActions.LoginSuccess, user.Login, sourceIp: sourceIp, cancellationToken: cancellationToken)
            .ConfigureAwait(false);

        return new LoginAttemptResult { Succeeded = true, User = user };
    }

    public Task RecordLogoutAsync(string login, string? sourceIp, CancellationToken cancellationToken = default) =>
        audit.WriteAsync(login, AuditActions.Logout, login, sourceIp: sourceIp, cancellationToken: cancellationToken);

    public async Task ChangeOwnPasswordAsync(
        Guid userId,
        string currentPassword,
        string newPassword,
        string? sourceIp,
        CancellationToken cancellationToken = default)
    {
        var user = await GetByIdAsync(userId, cancellationToken).ConfigureAwait(false)
            ?? throw new UserValidationException("Пользователь не найден.");

        if (passwordHasher.VerifyHashedPassword(user, user.PasswordHash, currentPassword) == PasswordVerificationResult.Failed)
        {
            throw new UserValidationException("Текущий пароль неверен.");
        }

        ValidateNewPassword(newPassword);
        user.PasswordHash = passwordHasher.HashPassword(user, newPassword);
        user.MustChangePassword = false;
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        await audit.WriteAsync(user.Login, AuditActions.PasswordChange, user.Login, sourceIp: sourceIp, cancellationToken: cancellationToken)
            .ConfigureAwait(false);
    }

    public async Task<User> CreateAsync(
        string actorLogin,
        UserRole actorRole,
        string login,
        string displayName,
        UserRole role,
        string initialPassword,
        CancellationToken cancellationToken = default)
    {
        await ActorGuard.RequireActiveAdminAsync(db, actorLogin, actorRole, cancellationToken).ConfigureAwait(false);
        var normalized = NormalizeLogin(login);
        if (string.IsNullOrWhiteSpace(normalized))
        {
            throw new UserValidationException("Укажите логин.");
        }

        if (string.IsNullOrWhiteSpace(displayName))
        {
            throw new UserValidationException("Укажите отображаемое имя.");
        }

        ValidateNewPassword(initialPassword);

        if (await db.Users.AnyAsync(x => x.Login.ToLower() == normalized, cancellationToken).ConfigureAwait(false))
        {
            throw new UserValidationException("Пользователь с таким логином уже есть.");
        }

        var user = new User
        {
            Id = Guid.NewGuid(),
            Login = login.Trim(),
            DisplayName = displayName.Trim(),
            Role = role,
            IsBuiltIn = false,
            MustChangePassword = false,
            IsDisabled = false,
            CreatedAtUtc = DateTimeOffset.UtcNow,
            FailedAttempts = 0,
            PasswordHash = string.Empty,
        };
        user.PasswordHash = passwordHasher.HashPassword(user, initialPassword);
        db.Users.Add(user);
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        await audit.WriteAsync(actorLogin, AuditActions.UserCreate, user.Login,
                after: $"{user.DisplayName}; {RoleDisplay(role)}", cancellationToken: cancellationToken)
            .ConfigureAwait(false);
        return user;
    }

    public async Task ChangeRoleAsync(
        string actorLogin,
        UserRole actorRole,
        Guid targetId,
        UserRole newRole,
        CancellationToken cancellationToken = default)
    {
        await ActorGuard.RequireActiveAdminAsync(db, actorLogin, actorRole, cancellationToken).ConfigureAwait(false);
        var target = await GetByIdAsync(targetId, cancellationToken).ConfigureAwait(false)
            ?? throw new UserValidationException("Пользователь не найден.");

        if (string.Equals(target.Login, actorLogin, StringComparison.OrdinalIgnoreCase))
        {
            throw new UserValidationException("Нельзя изменить свою роль.");
        }

        if (target.IsBuiltIn && newRole != UserRole.Admin)
        {
            throw new UserValidationException("Встроенного администратора нельзя понизить.");
        }

        if (target.Role == UserRole.Admin && newRole != UserRole.Admin)
        {
            await EnsureAnotherActiveAdminAsync(target.Id, cancellationToken).ConfigureAwait(false);
        }

        var before = RoleDisplay(target.Role);
        target.Role = newRole;
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        await audit.WriteAsync(actorLogin, AuditActions.UserRoleChange, target.Login,
                before: before, after: RoleDisplay(newRole), cancellationToken: cancellationToken)
            .ConfigureAwait(false);
    }

    public async Task SetDisabledAsync(
        string actorLogin,
        UserRole actorRole,
        Guid targetId,
        bool disabled,
        CancellationToken cancellationToken = default)
    {
        await ActorGuard.RequireActiveAdminAsync(db, actorLogin, actorRole, cancellationToken).ConfigureAwait(false);
        var target = await GetByIdAsync(targetId, cancellationToken).ConfigureAwait(false)
            ?? throw new UserValidationException("Пользователь не найден.");

        if (string.Equals(target.Login, actorLogin, StringComparison.OrdinalIgnoreCase))
        {
            throw new UserValidationException("Нельзя отключить свою учётную запись.");
        }

        if (disabled && target.Role == UserRole.Admin)
        {
            await EnsureAnotherActiveAdminAsync(target.Id, cancellationToken).ConfigureAwait(false);
        }

        target.IsDisabled = disabled;
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        await audit.WriteAsync(actorLogin,
                disabled ? AuditActions.UserDisable : AuditActions.UserEnable,
                target.Login, cancellationToken: cancellationToken)
            .ConfigureAwait(false);
    }

    public async Task ResetPasswordAsync(
        string actorLogin,
        UserRole actorRole,
        Guid targetId,
        string newPassword,
        bool mustChangePassword,
        CancellationToken cancellationToken = default)
    {
        await ActorGuard.RequireActiveAdminAsync(db, actorLogin, actorRole, cancellationToken).ConfigureAwait(false);
        ValidateNewPassword(newPassword);
        var target = await GetByIdAsync(targetId, cancellationToken).ConfigureAwait(false)
            ?? throw new UserValidationException("Пользователь не найден.");

        target.PasswordHash = passwordHasher.HashPassword(target, newPassword);
        target.MustChangePassword = mustChangePassword;
        target.FailedAttempts = 0;
        target.LockedUntilUtc = null;
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        await audit.WriteAsync(actorLogin, AuditActions.PasswordReset, target.Login,
                after: mustChangePassword ? "сменить при следующем входе" : null,
                cancellationToken: cancellationToken)
            .ConfigureAwait(false);
    }

    public async Task DeleteAsync(
        string actorLogin,
        UserRole actorRole,
        Guid targetId,
        CancellationToken cancellationToken = default)
    {
        await ActorGuard.RequireActiveAdminAsync(db, actorLogin, actorRole, cancellationToken).ConfigureAwait(false);
        var target = await GetByIdAsync(targetId, cancellationToken).ConfigureAwait(false)
            ?? throw new UserValidationException("Пользователь не найден.");

        if (target.IsBuiltIn)
        {
            throw new UserValidationException("Встроенного администратора нельзя удалить.");
        }

        if (string.Equals(target.Login, actorLogin, StringComparison.OrdinalIgnoreCase))
        {
            throw new UserValidationException("Нельзя удалить свою учётную запись.");
        }

        if (target.Role == UserRole.Admin && !target.IsDisabled)
        {
            await EnsureAnotherActiveAdminAsync(target.Id, cancellationToken).ConfigureAwait(false);
        }

        var login = target.Login;
        db.Users.Remove(target);
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        await audit.WriteAsync(actorLogin, AuditActions.UserDelete, login, cancellationToken: cancellationToken)
            .ConfigureAwait(false);
    }

    public Task<bool> IsPasswordDefaultAdminAsync(User user)
    {
        if (!user.IsBuiltIn || !string.Equals(user.Login, BuiltInAdminLogin, StringComparison.OrdinalIgnoreCase))
        {
            return Task.FromResult(false);
        }

        var result = passwordHasher.VerifyHashedPassword(user, user.PasswordHash, BuiltInAdminPassword);
        return Task.FromResult(result != PasswordVerificationResult.Failed);
    }

    public async Task<bool> MustForcePasswordChangeAsync(User user, CancellationToken cancellationToken = default)
    {
        if (user.MustChangePassword)
        {
            return true;
        }

        var forceDefault = await settings
            .GetBoolAsync(SettingRegistry.PanelForceDefaultPasswordChangeKey, cancellationToken)
            .ConfigureAwait(false);
        if (!forceDefault)
        {
            return false;
        }

        return await IsPasswordDefaultAdminAsync(user).ConfigureAwait(false);
    }

    private async Task EnsureAnotherActiveAdminAsync(Guid excludingId, CancellationToken cancellationToken)
    {
        var others = await db.Users.CountAsync(
                x => x.Id != excludingId && x.Role == UserRole.Admin && !x.IsDisabled,
                cancellationToken)
            .ConfigureAwait(false);
        if (others < 1)
        {
            throw new UserValidationException("Должен оставаться хотя бы один активный администратор.");
        }
    }

    private static void ValidateNewPassword(string password)
    {
        if (string.IsNullOrWhiteSpace(password) || password.Length < 4)
        {
            throw new UserValidationException("Пароль должен быть не короче 4 символов.");
        }
    }

    internal static string NormalizeLogin(string login) => login.Trim().ToLowerInvariant();

    internal static string RoleDisplay(UserRole role) => role switch
    {
        UserRole.Admin => "Администратор",
        UserRole.ReadOnly => "Только чтение",
        _ => role.ToString(),
    };
}
