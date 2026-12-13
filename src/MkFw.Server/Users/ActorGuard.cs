using Microsoft.EntityFrameworkCore;
using MkFw.Server.Auth;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;

namespace MkFw.Server.Users;

/// <summary>
/// Проверка прав на изменение по БД, а не только по роли из cookie:
/// пониженный или отключённый пользователь теряет право изменять сразу, не дожидаясь перепроверки сессии.
/// </summary>
public static class ActorGuard
{
    public static async Task RequirePermissionAsync(
        MkFwDbContext db,
        string actorLogin,
        UserRole claimedRole,
        string permission,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(actorLogin) || string.IsNullOrWhiteSpace(permission))
        {
            throw new PanelAccessException("Недостаточно прав для изменения.");
        }

        if (!PanelPermissions.Has(claimedRole, permission))
        {
            throw new PanelAccessException("Недостаточно прав для изменения.");
        }

        var login = actorLogin.Trim();
        var actor = await db.Users.AsNoTracking()
            .Where(x => x.Login == login)
            .Select(x => new { x.Role, x.IsDisabled })
            .FirstOrDefaultAsync(cancellationToken)
            .ConfigureAwait(false);

        if (actor is null || actor.IsDisabled || !PanelPermissions.Has(actor.Role, permission))
        {
            throw new PanelAccessException("Недостаточно прав для изменения.");
        }
    }

    /// <summary>Роль из БД, если логин жив и имеет право; иначе null.</summary>
    public static async Task<UserRole?> TryGetRoleIfPermittedAsync(
        MkFwDbContext db,
        string actorLogin,
        string permission,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(actorLogin) || string.IsNullOrWhiteSpace(permission))
        {
            return null;
        }

        var login = actorLogin.Trim();
        var actor = await db.Users.AsNoTracking()
            .Where(x => x.Login == login)
            .Select(x => new { x.Role, x.IsDisabled })
            .FirstOrDefaultAsync(cancellationToken)
            .ConfigureAwait(false);
        if (actor is null || actor.IsDisabled || !PanelPermissions.Has(actor.Role, permission))
        {
            return null;
        }

        return actor.Role;
    }

    public static async Task RequireAdminAsync(
        MkFwDbContext db,
        string actorLogin,
        UserRole claimedRole,
        CancellationToken cancellationToken)
    {
        if (claimedRole != UserRole.Admin)
        {
            throw new PanelAccessException("Нужна роль Администратор.");
        }

        if (string.IsNullOrWhiteSpace(actorLogin))
        {
            throw new PanelAccessException("Нужна роль Администратор.");
        }

        var login = actorLogin.Trim();
        var actor = await db.Users.AsNoTracking()
            .Where(x => x.Login == login)
            .Select(x => new { x.Role, x.IsDisabled })
            .FirstOrDefaultAsync(cancellationToken)
            .ConfigureAwait(false);

        if (actor is null || actor.IsDisabled || actor.Role != UserRole.Admin)
        {
            throw new PanelAccessException("Нужна роль Администратор.");
        }
    }
}
