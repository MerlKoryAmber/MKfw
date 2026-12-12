using System.Net;
using System.Text.RegularExpressions;
using Microsoft.Extensions.DependencyInjection;
using MkFw.Server.Data.Entities;
using MkFw.Server.Settings;
using MkFw.Server.Users;

namespace MkFw.Tests;

internal static class AuthTestHelper
{
    private static readonly Regex AntiForgeryRegex = new(
        "name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);

    public static HttpClient CreateClient(MkFwWebApplicationFactory factory) =>
        factory.CreateClient(new Microsoft.AspNetCore.Mvc.Testing.WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://localhost"), // cookie панели — только HTTPS
            AllowAutoRedirect = false,
            HandleCookies = true,
        });

    public static async Task<(HttpResponseMessage Response, string? ErrorHtml)> LoginAsync(
        HttpClient client,
        string login,
        string password,
        string? returnUrl = null)
    {
        var getUrl = string.IsNullOrWhiteSpace(returnUrl) ? "/login" : $"/login?returnUrl={Uri.EscapeDataString(returnUrl)}";
        var get = await client.GetAsync(getUrl);
        get.EnsureSuccessStatusCode();
        var html = await get.Content.ReadAsStringAsync();
        var token = ExtractAntiForgery(html);

        var form = new Dictionary<string, string>
        {
            ["Input.Login"] = login,
            ["Input.Password"] = password,
            ["__RequestVerificationToken"] = token,
        };
        if (!string.IsNullOrWhiteSpace(returnUrl))
        {
            form["returnUrl"] = returnUrl;
        }

        var post = await client.PostAsync("/login", new FormUrlEncodedContent(form));
        if (post.StatusCode == HttpStatusCode.OK)
        {
            var body = await post.Content.ReadAsStringAsync();
            return (post, body);
        }

        return (post, null);
    }

    public static string ExtractAntiForgery(string html)
    {
        var match = AntiForgeryRegex.Match(html);
        if (!match.Success)
        {
            throw new InvalidOperationException("Не найден antiforgery-токен на странице входа.");
        }

        return match.Groups[1].Value;
    }

    public static async Task EnsureReadOnlyUserAsync(
        MkFwWebApplicationFactory factory,
        string login = "reader",
        string password = "reader1")
    {
        await using var scope = factory.Services.CreateAsyncScope();
        var users = scope.ServiceProvider.GetRequiredService<IUserService>();
        var existing = await users.FindByLoginAsync(login);
        if (existing is not null)
        {
            return;
        }

        await users.CreateAsync("admin", UserRole.Admin, login, "Читатель", UserRole.ReadOnly, password);
    }

    public static async Task SetSettingAsync(
        MkFwWebApplicationFactory factory,
        string key,
        string value)
    {
        await using var scope = factory.Services.CreateAsyncScope();
        var settings = scope.ServiceProvider.GetRequiredService<ISettingsService>();
        await settings.SetAsync(key, value, "admin", UserRole.Admin);
    }
}
