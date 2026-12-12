using System.ComponentModel.DataAnnotations;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using MkFw.Server.Auth;
using MkFw.Server.Users;

namespace MkFw.Server.Pages.Account;

[AllowAnonymous]
public sealed class LoginModel(IUserService users) : PageModel
{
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
