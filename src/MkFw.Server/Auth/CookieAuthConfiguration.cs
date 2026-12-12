using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using MkFw.Server.Settings;

namespace MkFw.Server.Auth;

public static class CookieAuthConfiguration
{
    public static void Configure(CookieAuthenticationOptions options)
    {
        options.LoginPath = "/login";
        options.LogoutPath = "/account/logout";
        options.AccessDeniedPath = "/access-denied";
        options.SlidingExpiration = true;
        options.ExpireTimeSpan = TimeSpan.FromMinutes(SettingRegistry.PanelSessionIdleMinutesDefault);
        options.Cookie.Name = "mkfw.panel";
        options.Cookie.HttpOnly = true;
        options.Cookie.SecurePolicy = CookieSecurePolicy.Always; // панель только по HTTPS
        options.Cookie.SameSite = SameSiteMode.Lax;

        options.Events = new CookieAuthenticationEvents
        {
            OnSigningIn = async context =>
            {
                var minutes = await GetIdleMinutesAsync(context.HttpContext).ConfigureAwait(false);
                context.Properties.IsPersistent = true;
                context.Properties.AllowRefresh = true;
                context.Properties.ExpiresUtc = DateTimeOffset.UtcNow.AddMinutes(minutes);
            },
            OnValidatePrincipal = async context =>
            {
                // Пользователь удалён/отключён/сменил роль или пароль → cookie недействителен сразу (не только в Blazor-сессии).
                if (!await IsStampCurrentAsync(context).ConfigureAwait(false))
                {
                    context.RejectPrincipal();
                    await context.HttpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme).ConfigureAwait(false);
                    return;
                }

                var minutes = await GetIdleMinutesAsync(context.HttpContext).ConfigureAwait(false);
                var issued = context.Properties.IssuedUtc ?? DateTimeOffset.UtcNow;
                var currentExpiry = context.Properties.ExpiresUtc;
                var desiredExpiry = DateTimeOffset.UtcNow.AddMinutes(minutes);

                // Обновляем срок при скольжении / смене настройки без перезапуска.
                if (currentExpiry is null
                    || Math.Abs((currentExpiry.Value - desiredExpiry).TotalSeconds) > 30
                    || (DateTimeOffset.UtcNow - issued) > TimeSpan.FromMinutes(1))
                {
                    context.Properties.ExpiresUtc = desiredExpiry;
                    context.ShouldRenew = true;
                }
            },
        };
    }

    private static async Task<bool> IsStampCurrentAsync(CookieValidatePrincipalContext context)
    {
        var principal = context.Principal;
        var userId = principal is null ? null : PanelClaims.GetUserId(principal);
        if (userId is null)
        {
            return false;
        }

        var users = context.HttpContext.RequestServices.GetRequiredService<MkFw.Server.Users.IUserService>();
        var dbUser = await users.GetByIdAsync(userId.Value, context.HttpContext.RequestAborted).ConfigureAwait(false);
        if (dbUser is null || dbUser.IsDisabled)
        {
            return false;
        }

        var stamp = principal!.FindFirst(AuthConstants.SecurityStampClaimType)?.Value;
        return string.Equals(stamp, PanelClaims.BuildStamp(dbUser), StringComparison.Ordinal);
    }

    private static async Task<int> GetIdleMinutesAsync(HttpContext httpContext)
    {
        var settings = httpContext.RequestServices.GetRequiredService<ISettingsService>();
        try
        {
            return await settings.GetIntAsync(SettingRegistry.PanelSessionIdleMinutesKey).ConfigureAwait(false);
        }
        catch
        {
            return SettingRegistry.PanelSessionIdleMinutesDefault;
        }
    }
}
