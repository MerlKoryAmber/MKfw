using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using MkFw.Server.Data.Entities;

namespace MkFw.Server.Auth;

public static class PanelClaims
{
    public static ClaimsPrincipal CreatePrincipal(User user)
    {
        var claims = new List<Claim>
        {
            new(ClaimTypes.NameIdentifier, user.Id.ToString("D")),
            new(ClaimTypes.Name, user.Login),
            new(AuthConstants.DisplayNameClaimType, user.DisplayName),
            new(AuthConstants.RoleClaimType, user.Role.ToString()),
            new(ClaimTypes.Role, user.Role.ToString()),
            new(AuthConstants.AuthSourceClaimType, user.AuthSource.ToString()),
            new(AuthConstants.SecurityStampClaimType, BuildStamp(user)),
        };
        var identity = new ClaimsIdentity(claims, Microsoft.AspNetCore.Authentication.Cookies.CookieAuthenticationDefaults.AuthenticationScheme);
        return new ClaimsPrincipal(identity);
    }

    public static string BuildStamp(User user) =>
        $"{user.Role}|{user.AuthSource}|{(user.IsDisabled ? 1 : 0)}|{user.MustChangePassword}|{StableHash(user.PasswordHash)}|{user.AdMappedGroup}";

    public static UserAuthSource GetAuthSource(ClaimsPrincipal principal)
    {
        var raw = principal.FindFirstValue(AuthConstants.AuthSourceClaimType);
        return Enum.TryParse<UserAuthSource>(raw, out var src) ? src : UserAuthSource.Local;
    }

    private static string StableHash(string value)
    {
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(value));
        return Convert.ToHexString(hash.AsSpan(0, 8));
    }


    public static Guid? GetUserId(ClaimsPrincipal principal)
    {
        var raw = principal.FindFirstValue(ClaimTypes.NameIdentifier);
        return Guid.TryParse(raw, out var id) ? id : null;
    }

    public static UserRole? GetRole(ClaimsPrincipal principal)
    {
        var raw = principal.FindFirstValue(AuthConstants.RoleClaimType)
            ?? principal.FindFirstValue(ClaimTypes.Role);
        return Enum.TryParse<UserRole>(raw, out var role) ? role : null;
    }
}
