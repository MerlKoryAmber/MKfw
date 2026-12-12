using System.Net;
using Microsoft.Extensions.DependencyInjection;
using MkFw.Server.Data.Entities;
using MkFw.Server.Settings;
using MkFw.Server.Users;

namespace MkFw.Tests;

/// <summary>Сессия с устаревшими правами: решение по БД, а не по роли из cookie.</summary>
public sealed class StaleSessionTests : IClassFixture<MkFwWebApplicationFactory>
{
    private readonly MkFwWebApplicationFactory _factory;

    public StaleSessionTests(MkFwWebApplicationFactory factory) => _factory = factory;

    [Fact]
    public async Task Страница_входа_и_её_стили_доступны_без_входа()
    {
        var client = AuthTestHelper.CreateClient(_factory);
        var login = await client.GetStringAsync("/login");
        var href = System.Text.RegularExpressions.Regex.Match(login, "href=\"(/?css/[^\"]+\\.css)\"").Groups[1].Value;
        Assert.False(string.IsNullOrEmpty(href), "На странице входа нет ссылки на css");

        var css = await client.GetAsync(href.StartsWith('/') ? href : "/" + href);
        Assert.Equal(HttpStatusCode.OK, css.StatusCode);
    }

    [Fact]
    public async Task Пониженный_админ_со_старой_ролью_не_меняет_настройки()
    {
        var login = "claude-adm-" + Guid.NewGuid().ToString("N")[..6];
        await using var scope = _factory.Services.CreateAsyncScope();
        var users = scope.ServiceProvider.GetRequiredService<IUserService>();
        var settings = scope.ServiceProvider.GetRequiredService<ISettingsService>();

        var created = await users.CreateAsync("admin", UserRole.Admin, login, "Тест", UserRole.Admin, "Passw0rd!x");
        await users.ChangeRoleAsync("admin", UserRole.Admin, created.Id, UserRole.ReadOnly);

        // роль в «cookie» всё ещё Admin
        await Assert.ThrowsAsync<PanelAccessException>(() =>
            settings.SetAsync(SettingRegistry.AgentPollIntervalSecondsKey, "120", login, UserRole.Admin));
    }

    [Fact]
    public async Task Отключённый_пользователь_теряет_доступ_по_HTTP_сразу()
    {
        var login = "claude-off-" + Guid.NewGuid().ToString("N")[..6];
        const string password = "Passw0rd!y";
        Guid id;
        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var users = scope.ServiceProvider.GetRequiredService<IUserService>();
            id = (await users.CreateAsync("admin", UserRole.Admin, login, "Тест", UserRole.ReadOnly, password)).Id;
        }

        var client = AuthTestHelper.CreateClient(_factory);
        var (loginResponse, _) = await AuthTestHelper.LoginAsync(client, login, password);
        Assert.True(loginResponse.StatusCode is HttpStatusCode.Redirect or HttpStatusCode.Found or HttpStatusCode.SeeOther);

        var before = await client.GetAsync("/audit");
        Assert.Equal(HttpStatusCode.OK, before.StatusCode);

        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var users = scope.ServiceProvider.GetRequiredService<IUserService>();
            await users.SetDisabledAsync("admin", UserRole.Admin, id, disabled: true);
        }

        var after = await client.GetAsync("/audit");
        Assert.True(
            after.StatusCode is HttpStatusCode.Redirect or HttpStatusCode.Found or HttpStatusCode.SeeOther,
            $"Ожидался редирект на вход, получено {(int)after.StatusCode}");
        Assert.Contains("/login", after.Headers.Location?.OriginalString ?? string.Empty);
    }
}
