using Microsoft.EntityFrameworkCore;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;

namespace MkFw.Server.Users;

/// <summary>
/// Проверка прав на изменение по БД, а не только по роли из cookie:
/// пониженный или отключённый администратор теряет право изменять сразу, не дожидаясь перепроверки сессии.
/// </summary>
public static class ActorGuard
{
    public static async Task RequireActiveAdminAsync(
        MkFwDbContext db,
        string actorLogin,
        UserRole claimedRole,
        CancellationToken cancellationToken)
    {
        if (claimedRole != UserRole.Admin || string.IsNullOrWhiteSpace(actorLogin))
        {
            throw new PanelAccessException("Недостаточно прав для изменения.");
        }

        var login = actorLogin.Trim();
        var actor = await db.Users.AsNoTracking()
            .Where(x => x.Login == login)
            .Select(x => new { x.Role, x.IsDisabled })
            .FirstOrDefaultAsync(cancellationToken)
            .ConfigureAwait(false);

        if (actor is null || actor.IsDisabled || actor.Role != UserRole.Admin)
        {
            throw new PanelAccessException("Недостаточно прав для изменения.");
        }
    }
}
