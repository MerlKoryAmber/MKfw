using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using MkFw.Server.Audit;
using MkFw.Server.Auth;
using MkFw.Server.Auth.Ad;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;
using MkFw.Server.Settings;

namespace MkFw.Server.Users;

public sealed class UserService(
    MkFwDbContext db,
    IPasswordHasher<User> passwordHasher,
    ISettingsService settings,
    IAuditService audit,
    IAdAuthService adAuth,
    ILoginLockoutService lockout) : IUserService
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
            AuthSource = UserAuthSource.Local,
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
        if (string.IsNullOrWhiteSpace(password))
        {
            await audit.WriteAsync("система", AuditActions.LoginFailure, login, after: "пустой пароль", sourceIp: sourceIp, cancellationToken: cancellationToken)
                .ConfigureAwait(false);
            return new LoginAttemptResult { Succeeded = false, ErrorMessage = GenericLoginError };
        }

        var normalized = AdLoginNormalizer.Normalize(login);
        var user = await FindByLoginAsync(normalized.SamAccountName, cancellationToken).ConfigureAwait(false)
            ?? await FindByLoginAsync(login, cancellationToken).ConfigureAwait(false);

        // Локальная учётка с тем же логином — только локальный вход (ADR-0006).
        if (user is not null && user.AuthSource == UserAuthSource.Local)
        {
            return await TryLocalLoginAsync(user, password, sourceIp, cancellationToken).ConfigureAwait(false);
        }

        if (user is not null && user.AuthSource == UserAuthSource.ActiveDirectory)
        {
            if (user.IsDisabled)
            {
                await audit.WriteAsync(user.Login, AuditActions.LoginFailure, user.Login,
                        after: "учётная запись отключена (AD)", sourceIp: sourceIp, cancellationToken: cancellationToken)
                    .ConfigureAwait(false);
                return new LoginAttemptResult { Succeeded = false, ErrorMessage = GenericLoginError };
            }

            return await TryAdLoginAsync(user, login, password, sourceIp, provision: false, cancellationToken)
                .ConfigureAwait(false);
        }

        // Нет локальной учётки — пробуем AD (автосоздание).
        if (await adAuth.IsEnabledAsync(cancellationToken).ConfigureAwait(false))
        {
            return await TryAdLoginAsync(existing: null, login, password, sourceIp, provision: true, cancellationToken)
                .ConfigureAwait(false);
        }

        await audit.WriteAsync("система", AuditActions.LoginFailure, login, after: "пользователь не найден", sourceIp: sourceIp, cancellationToken: cancellationToken)
            .ConfigureAwait(false);
        return new LoginAttemptResult { Succeeded = false, ErrorMessage = GenericLoginError };
    }

    private async Task<LoginAttemptResult> TryLocalLoginAsync(
        User user,
        string password,
        string? sourceIp,
        CancellationToken cancellationToken)
    {
        if (user.IsDisabled)
        {
            await audit.WriteAsync(user.Login, AuditActions.LoginFailure, user.Login, after: "учётная запись отключена", sourceIp: sourceIp, cancellationToken: cancellationToken)
                .ConfigureAwait(false);
            return new LoginAttemptResult { Succeeded = false, ErrorMessage = GenericLoginError };
        }

        var throttle = await lockout.CheckAsync(user.Login, sourceIp, cancellationToken).ConfigureAwait(false);
        if (throttle.IsLocked)
        {
            await audit.WriteAsync(user.Login, AuditActions.LoginFailure, user.Login,
                    after: $"блокировка перебора ({throttle.LockedBy})", sourceIp: sourceIp, cancellationToken: cancellationToken)
                .ConfigureAwait(false);
            return new LoginAttemptResult
            {
                Succeeded = false,
                IsLockedOut = true,
                ErrorMessage = "Учётная запись временно заблокирована. Попробуйте позже.",
            };
        }

        if (throttle.DelayMilliseconds > 0)
        {
            await Task.Delay(throttle.DelayMilliseconds, cancellationToken).ConfigureAwait(false);
        }

        var verify = passwordHasher.VerifyHashedPassword(user, user.PasswordHash, password);
        if (verify == PasswordVerificationResult.Failed)
        {
            var afterFail = await lockout.RecordFailureAsync(user.Login, sourceIp, cancellationToken).ConfigureAwait(false);
            user.FailedAttempts += 1;
            // LockedUntilUtc на пользователе больше не ставим — блокировка только login+IP / IP (анти-DoS админа).
            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
            await audit.WriteAsync(user.Login, AuditActions.LoginFailure, user.Login,
                    after: "неверный пароль (локальный)", sourceIp: sourceIp, cancellationToken: cancellationToken)
                .ConfigureAwait(false);
            if (afterFail.IsLocked)
            {
                await audit.WriteAsync(user.Login, AuditActions.LoginLockout, user.Login,
                        after: $"до {afterFail.LockedUntilUtc:u} ({afterFail.LockedBy})",
                        sourceIp: sourceIp, cancellationToken: cancellationToken)
                    .ConfigureAwait(false);
            }

            return new LoginAttemptResult
            {
                Succeeded = false,
                IsLockedOut = afterFail.IsLocked,
                ErrorMessage = afterFail.IsLocked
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
        await lockout.RecordSuccessAsync(user.Login, sourceIp, cancellationToken).ConfigureAwait(false);
        await audit.WriteAsync(user.Login, AuditActions.LoginSuccess, user.Login,
                after: "локальный", sourceIp: sourceIp, cancellationToken: cancellationToken)
            .ConfigureAwait(false);

        return new LoginAttemptResult { Succeeded = true, User = user };
    }

    private async Task<LoginAttemptResult> TryAdLoginAsync(
        User? existing,
        string login,
        string password,
        string? sourceIp,
        bool provision,
        CancellationToken cancellationToken)
    {
        var normalized = AdLoginNormalizer.Normalize(login);
        var lookupKey = string.IsNullOrWhiteSpace(normalized.LookupKey)
            ? normalized.SamAccountName
            : normalized.LookupKey;

        var throttle = await lockout.CheckAsync(lookupKey, sourceIp, cancellationToken).ConfigureAwait(false);
        if (throttle.IsLocked)
        {
            await audit.WriteAsync(existing?.Login ?? "система", AuditActions.LoginFailure, lookupKey,
                    after: $"AD: блокировка перебора ({throttle.LockedBy})", sourceIp: sourceIp, cancellationToken: cancellationToken)
                .ConfigureAwait(false);
            return new LoginAttemptResult
            {
                Succeeded = false,
                IsLockedOut = true,
                ErrorMessage = "Учётная запись временно заблокирована. Попробуйте позже.",
            };
        }

        if (throttle.DelayMilliseconds > 0)
        {
            await Task.Delay(throttle.DelayMilliseconds, cancellationToken).ConfigureAwait(false);
        }

        var auth = await adAuth.AuthenticateAsync(login, password, cancellationToken).ConfigureAwait(false);
        if (!auth.Succeeded || auth.Role is null || string.IsNullOrWhiteSpace(auth.Login))
        {
            var afterFail = await lockout.RecordFailureAsync(lookupKey, sourceIp, cancellationToken).ConfigureAwait(false);
            if (existing is not null)
            {
                existing.FailedAttempts += 1;
                await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
            }

            var target = existing?.Login ?? login;
            await audit.WriteAsync(existing?.Login ?? "система", AuditActions.LoginFailure, target,
                    after: $"AD: {auth.ErrorMessageRu ?? "отказ"}", sourceIp: sourceIp, cancellationToken: cancellationToken)
                .ConfigureAwait(false);
            if (afterFail.IsLocked)
            {
                await audit.WriteAsync(existing?.Login ?? "система", AuditActions.LoginLockout, target,
                        after: $"до {afterFail.LockedUntilUtc:u} ({afterFail.LockedBy})",
                        sourceIp: sourceIp, cancellationToken: cancellationToken)
                    .ConfigureAwait(false);
            }

            var msg = auth.ErrorMessageRu is not null
                && auth.ErrorMessageRu.Contains("сопоставленной группы", StringComparison.Ordinal)
                    ? auth.ErrorMessageRu
                    : GenericLoginError;
            return new LoginAttemptResult
            {
                Succeeded = false,
                IsLockedOut = afterFail.IsLocked,
                ErrorMessage = afterFail.IsLocked
                    ? "Учётная запись временно заблокирована. Попробуйте позже."
                    : msg,
            };
        }

        User user;
        if (existing is null)
        {
            if (!provision)
            {
                return new LoginAttemptResult { Succeeded = false, ErrorMessage = GenericLoginError };
            }

            // конфликт: локальная с тем же ключом могла появиться параллельно
            var clash = await FindByLoginAsync(auth.Login, cancellationToken).ConfigureAwait(false);
            if (clash is not null && clash.AuthSource == UserAuthSource.Local)
            {
                await audit.WriteAsync("система", AuditActions.LoginFailure, auth.Login,
                        after: "AD: логин занят локальной учёткой", sourceIp: sourceIp, cancellationToken: cancellationToken)
                    .ConfigureAwait(false);
                return new LoginAttemptResult
                {
                    Succeeded = false,
                    ErrorMessage = "Логин занят локальной учёткой. Войдите локальным паролем или обратитесь к администратору.",
                };
            }

            if (clash is not null)
            {
                if (clash.IsDisabled)
                {
                    await audit.WriteAsync(clash.Login, AuditActions.LoginFailure, clash.Login,
                            after: "учётная запись отключена (AD, гонка автосоздания)",
                            sourceIp: sourceIp, cancellationToken: cancellationToken)
                        .ConfigureAwait(false);
                    return new LoginAttemptResult { Succeeded = false, ErrorMessage = GenericLoginError };
                }

                user = clash;
            }
            else
            {
                user = new User
                {
                    Id = Guid.NewGuid(),
                    Login = auth.Login,
                    DisplayName = auth.DisplayName ?? auth.Login,
                    PasswordHash = AdAuthService.UnusablePasswordHash,
                    Role = auth.Role.Value,
                    AuthSource = UserAuthSource.ActiveDirectory,
                    AdUserDn = auth.UserDn,
                    AdMappedGroup = auth.MatchedGroup,
                    IsBuiltIn = false,
                    MustChangePassword = false,
                    IsDisabled = false,
                    CreatedAtUtc = DateTimeOffset.UtcNow,
                    FailedAttempts = 0,
                };
                db.Users.Add(user);
                await audit.WriteAsync("система", AuditActions.UserCreate, user.Login,
                        after: $"AD; {RoleDisplay(user.Role)}; группа {auth.MatchedGroup}",
                        cancellationToken: cancellationToken)
                    .ConfigureAwait(false);
            }
        }
        else
        {
            user = existing;
        }

        var beforeRole = user.Role;
        user.Role = auth.Role.Value;
        user.DisplayName = auth.DisplayName ?? user.DisplayName;
        user.AdUserDn = auth.UserDn;
        user.AdMappedGroup = auth.MatchedGroup;
        user.AuthSource = UserAuthSource.ActiveDirectory;
        user.PasswordHash = AdAuthService.UnusablePasswordHash;
        user.MustChangePassword = false;
        user.FailedAttempts = 0;
        user.LockedUntilUtc = null;
        user.LastLoginAtUtc = DateTimeOffset.UtcNow;
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        await lockout.RecordSuccessAsync(lookupKey, sourceIp, cancellationToken).ConfigureAwait(false);

        if (beforeRole != user.Role)
        {
            await audit.WriteAsync(user.Login, AuditActions.UserRoleChange, user.Login,
                    before: RoleDisplay(beforeRole), after: $"{RoleDisplay(user.Role)} (AD)",
                    cancellationToken: cancellationToken)
                .ConfigureAwait(false);
        }

        await audit.WriteAsync(user.Login, AuditActions.LoginSuccess, user.Login,
                after: $"AD; группа {auth.MatchedGroup}", sourceIp: sourceIp, cancellationToken: cancellationToken)
            .ConfigureAwait(false);

        return new LoginAttemptResult { Succeeded = true, User = user };
    }

    /// <summary>Обновление роли AD при перепроверке сессии. Возвращает false — сессию сбросить.</summary>
    public async Task<bool> RefreshAdSessionAsync(User user, CancellationToken cancellationToken = default)
    {
        if (user.AuthSource != UserAuthSource.ActiveDirectory)
        {
            return true;
        }

        if (user.IsDisabled)
        {
            return false;
        }

        var refresh = await adAuth.RefreshRoleAsync(user, cancellationToken).ConfigureAwait(false);
        if (refresh.Unavailable)
        {
            // DC недоступен — не повышаем и не выкидываем (ADR-0006).
            return true;
        }

        // Ошибка, отличная от «каталог недоступен» (нет записи, несколько, отключена, нет группы) —
        // сбросить ВСЕ cookie этой учётки: меняем штамп в БД (не только текущий запрос).
        if (!refresh.Succeeded)
        {
            InvalidateSessionStamp(user);
            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
            await audit.WriteAsync(user.Login, AuditActions.UserRoleChange, user.Login,
                    before: RoleDisplay(user.Role),
                    after: $"перепроверка AD — сессия сброшена: {refresh.ErrorMessageRu ?? "отказ"}",
                    cancellationToken: cancellationToken)
                .ConfigureAwait(false);
            return false;
        }

        if (refresh.Role is null)
        {
            var before = user.Role;
            user.Role = UserRole.ReadOnly;
            user.AdMappedGroup = null;
            InvalidateSessionStamp(user);
            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
            await audit.WriteAsync(user.Login, AuditActions.UserRoleChange, user.Login,
                    before: RoleDisplay(before), after: "нет группы AD / учётка недоступна — сессия сброшена",
                    cancellationToken: cancellationToken)
                .ConfigureAwait(false);
            return false;
        }

        if (user.Role != refresh.Role.Value
            || !string.Equals(user.AdMappedGroup, refresh.MatchedGroup, StringComparison.OrdinalIgnoreCase))
        {
            var before = user.Role;
            user.Role = refresh.Role.Value;
            user.AdMappedGroup = refresh.MatchedGroup;
            if (!string.IsNullOrWhiteSpace(refresh.DisplayName))
            {
                user.DisplayName = refresh.DisplayName;
            }

            if (!string.IsNullOrWhiteSpace(refresh.UserDn))
            {
                user.AdUserDn = refresh.UserDn;
            }

            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
            if (before != user.Role)
            {
                await audit.WriteAsync(user.Login, AuditActions.UserRoleChange, user.Login,
                        before: RoleDisplay(before), after: $"{RoleDisplay(user.Role)} (перепроверка AD)",
                        cancellationToken: cancellationToken)
                    .ConfigureAwait(false);
            }

            // смена роли → штамп cookie устареет → ValidateAuthenticationState вернёт false
        }

        return true;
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

        if (user.AuthSource == UserAuthSource.ActiveDirectory)
        {
            throw new UserValidationException("Пароль учётки AD меняется в каталоге домена, не в панели.");
        }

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
        await ActorGuard.RequirePermissionAsync(db, actorLogin, actorRole, PanelPermissions.UsersManage, cancellationToken).ConfigureAwait(false);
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
            AuthSource = UserAuthSource.Local,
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
        await ActorGuard.RequirePermissionAsync(db, actorLogin, actorRole, PanelPermissions.UsersManage, cancellationToken).ConfigureAwait(false);
        var target = await GetByIdAsync(targetId, cancellationToken).ConfigureAwait(false)
            ?? throw new UserValidationException("Пользователь не найден.");

        if (target.AuthSource == UserAuthSource.ActiveDirectory)
        {
            throw new UserValidationException("Роль учётки AD задаётся группами каталога, вручную менять нельзя.");
        }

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
        await ActorGuard.RequirePermissionAsync(db, actorLogin, actorRole, PanelPermissions.UsersManage, cancellationToken).ConfigureAwait(false);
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
        await ActorGuard.RequirePermissionAsync(db, actorLogin, actorRole, PanelPermissions.UsersManage, cancellationToken).ConfigureAwait(false);
        ValidateNewPassword(newPassword);
        var target = await GetByIdAsync(targetId, cancellationToken).ConfigureAwait(false)
            ?? throw new UserValidationException("Пользователь не найден.");

        if (target.AuthSource == UserAuthSource.ActiveDirectory)
        {
            throw new UserValidationException("У учётки AD нет пароля панели — сброс не применим.");
        }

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
        await ActorGuard.RequirePermissionAsync(db, actorLogin, actorRole, PanelPermissions.UsersManage, cancellationToken).ConfigureAwait(false);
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
        if (user.AuthSource == UserAuthSource.ActiveDirectory)
        {
            return false;
        }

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

    /// <summary>
    /// Меняет поле, входящее в cookie-штамп, чтобы все сессии учётки отвергались сразу.
    /// Для AD PasswordHash — маркер (не пароль); при следующем входе снова станет «!».
    /// </summary>
    internal static void InvalidateSessionStamp(User user) =>
        user.PasswordHash = AdAuthService.UnusablePasswordHash + Guid.NewGuid().ToString("N");

    internal static string NormalizeLogin(string login) => login.Trim().ToLowerInvariant();

    internal static string RoleDisplay(UserRole role) => PanelPermissions.RoleDisplayRu(role);
}
