using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using MkFw.Server.Users;

namespace MkFw.Server.Pages.Account;

[Authorize]
public sealed class LogoutModel(IUserService users) : PageModel
{
    public async Task<IActionResult> OnPostAsync()
    {
        var login = User.Identity?.Name ?? "система";
        var ip = HttpContext.Connection.RemoteIpAddress?.ToString();
        await users.RecordLogoutAsync(login, ip, HttpContext.RequestAborted).ConfigureAwait(false);
        await HttpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme).ConfigureAwait(false);
        return LocalRedirect("/login");
    }

    public IActionResult OnGet() => RedirectToPage("/Account/Login");
}
