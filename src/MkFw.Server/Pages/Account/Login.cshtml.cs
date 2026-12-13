using System.ComponentModel.DataAnnotations;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.RateLimiting;
using MkFw.Server.Auth;
using MkFw.Server.Users;

namespace MkFw.Server.Pages.Account;

[AllowAnonymous]
[EnableRateLimiting("panel-login")]
public sealed class LoginModel(
    IUserService users,
    Microsoft.Extensions.Options.IOptions<MkFw.Server.Configuration.MkFwOptions> options,
    MkFw.Server.Audit.IAuditService audit) : PageModel
{
    public bool DevPasswordless => options.Value.DevPasswordlessLogin;

    public IReadOnlyList<MkFw.Server.Data.Entities.User> DevUsers { get; private set; } = [];

    public override async Task OnPageHandlerExecutionAsync(
        Microsoft.AspNetCore.Mvc.Filters.PageHandlerExecutingContext context,
        Microsoft.AspNetCore.Mvc.Filters.PageHandlerExecutionDelegate next)
    {
        if (DevPasswordless)
        {
            DevUsers = (await users.ListAsync(HttpContext.RequestAborted).ConfigureAwait(false))
                .Where(u => !u.IsDisabled).OrderBy(u => u.Login).ToList();
        }

        await next().ConfigureAwait(false);
    }

    /// <summary>Режим разработки: вход выбранной учёткой без пароля. Выключен — 404. Вне rate limit.</summary>
    [DisableRateLimiting]
    public async Task<IActionResult> OnPostDevAsync(Guid userId, string? returnUrl = null)
    {
        if (!DevPasswordless)
        {
            return NotFound();
        }

        var user = await users.GetByIdAsync(userId, HttpContext.RequestAborted).ConfigureAwait(false);
        if (user is null || user.IsDisabled)
        {
            ErrorMessage = "Учётка не найдена или отключена.";
            return Page();
        }

        await HttpContext.SignInAsync(
                CookieAuthenticationDefaults.AuthenticationScheme,
                PanelClaims.CreatePrincipal(user),
                new AuthenticationProperties { IsPersistent = true, AllowRefresh = true })
            .ConfigureAwait(false);
        await audit.WriteAsync(user.Login, MkFw.Server.Audit.AuditActions.LoginDevPasswordless, user.Login,
                sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString(), cancellationToken: HttpContext.RequestAborted)
            .ConfigureAwait(false);

        return LocalRedirect(!string.IsNullOrWhiteSpace(returnUrl) && Url.IsLocalUrl(returnUrl) ? returnUrl : "/");
    }

    [BindProperty]
    public InputModel Input { get; set; } = new();

    public string? ErrorMessage { get; set; }

    public string? ReturnUrl { get; set; }

    public IActionResult OnGet(string? returnUrl = null)
    {
        ReturnUrl = returnUrl;
        if (User.Identity?.IsAuthenticated == true)
        {
            return LocalRedirect(string.IsNullOrWhiteSpace(returnUrl) ? "/" : returnUrl);
        }

        return Page();
    }

    public async Task<IActionResult> OnPostAsync(string? returnUrl = null)
    {
        ReturnUrl = returnUrl;
        if (!ModelState.IsValid)
        {
            ErrorMessage = "Укажите логин и пароль.";
            return Page();
        }

        var ip = HttpContext.Connection.RemoteIpAddress?.ToString();
        var result = await users.TryLoginAsync(Input.Login, Input.Password, ip, HttpContext.RequestAborted)
            .ConfigureAwait(false);

        if (!result.Succeeded || result.User is null)
        {
            ErrorMessage = result.ErrorMessage;
            Input.Password = string.Empty;
            return Page();
        }

        var principal = PanelClaims.CreatePrincipal(result.User);
        await HttpContext.SignInAsync(
                CookieAuthenticationDefaults.AuthenticationScheme,
                principal,
                new AuthenticationProperties
                {
                    IsPersistent = true,
                    AllowRefresh = true,
                })
            .ConfigureAwait(false);

        if (await users.MustForcePasswordChangeAsync(result.User, HttpContext.RequestAborted).ConfigureAwait(false))
        {
            return LocalRedirect("/change-password");
        }

        if (!string.IsNullOrWhiteSpace(returnUrl) && Url.IsLocalUrl(returnUrl))
        {
            return LocalRedirect(returnUrl);
        }

        return LocalRedirect("/");
    }

    public sealed class InputModel
    {
        [Required(ErrorMessage = "Укажите логин.")]
        public string Login { get; set; } = string.Empty;

        [Required(ErrorMessage = "Укажите пароль.")]
        [DataType(DataType.Password)]
        public string Password { get; set; } = string.Empty;
    }
}
