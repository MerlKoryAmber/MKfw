using System.Security.Claims;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.Components.Server;
using MkFw.Server.Data.Entities;
using MkFw.Server.Users;

namespace MkFw.Server.Auth;

public sealed class RevalidatingPanelAuthenticationStateProvider(
    ILoggerFactory loggerFactory,
    IServiceScopeFactory scopeFactory)
    : RevalidatingServerAuthenticationStateProvider(loggerFactory)
{
    protected override TimeSpan RevalidationInterval => TimeSpan.FromMinutes(1);

    protected override async Task<bool> ValidateAuthenticationStateAsync(
        AuthenticationState authenticationState,
        CancellationToken cancellationToken)
    {
        var user = authenticationState.User;
        if (user.Identity?.IsAuthenticated != true)
        {
            return false;
        }

        var userId = PanelClaims.GetUserId(user);
        if (userId is null)
        {
            return false;
        }

        await using var scope = scopeFactory.CreateAsyncScope();
        var users = scope.ServiceProvider.GetRequiredService<IUserService>();
        var dbUser = await users.GetByIdAsync(userId.Value, cancellationToken).ConfigureAwait(false);
        if (dbUser is null || dbUser.IsDisabled)
        {
            return false;
        }

        if (dbUser.AuthSource == UserAuthSource.ActiveDirectory)
        {
            var keep = await users.RefreshAdSessionAsync(dbUser, cancellationToken).ConfigureAwait(false);
            if (!keep)
            {
                return false;
            }

            // перечитать после возможного обновления роли
            dbUser = await users.GetByIdAsync(userId.Value, cancellationToken).ConfigureAwait(false);
            if (dbUser is null || dbUser.IsDisabled)
            {
                return false;
            }
        }

        var stamp = user.FindFirstValue(AuthConstants.SecurityStampClaimType);
        if (!string.Equals(stamp, PanelClaims.BuildStamp(dbUser), StringComparison.Ordinal))
        {
            return false;
        }

        return true;
    }
}
