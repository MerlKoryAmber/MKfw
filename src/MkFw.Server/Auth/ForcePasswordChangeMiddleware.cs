using MkFw.Server.Users;

namespace MkFw.Server.Auth;

public sealed class ForcePasswordChangeMiddleware(RequestDelegate next)
{
    private static readonly PathString ChangePasswordPath = new("/change-password");
    private static readonly PathString LogoutPath = new("/account/logout");
    private static readonly PathString LoginPath = new("/login");

    public async Task InvokeAsync(HttpContext context, IUserService users)
    {
        if (context.User.Identity?.IsAuthenticated == true
            && !IsExempt(context.Request.Path))
        {
            var userId = PanelClaims.GetUserId(context.User);
            if (userId is not null)
            {
                var dbUser = await users.GetByIdAsync(userId.Value, context.RequestAborted).ConfigureAwait(false);
                if (dbUser is not null
                    && await users.MustForcePasswordChangeAsync(dbUser, context.RequestAborted).ConfigureAwait(false))
                {
                    context.Response.Redirect(ChangePasswordPath);
                    return;
                }
            }
        }

        await next(context).ConfigureAwait(false);
    }

    private static bool IsExempt(PathString path) =>
        path.StartsWithSegments(ChangePasswordPath)
        || path.StartsWithSegments(LogoutPath)
        || path.StartsWithSegments(LoginPath)
        || path.StartsWithSegments("/health")
        || path.StartsWithSegments("/_framework")
        || path.StartsWithSegments("/_blazor")
        || path.StartsWithSegments("/css")
        || path.Value?.StartsWith("/_", StringComparison.Ordinal) == true;
}
