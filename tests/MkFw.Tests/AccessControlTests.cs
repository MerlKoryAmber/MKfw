using System.Net;
using Microsoft.Extensions.DependencyInjection;
using MkFw.Server.Audit;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;
using MkFw.Server.Settings;
using MkFw.Server.Users;
using static System.Net.WebUtility;

namespace MkFw.Tests;

public sealed class AccessControlTests : IClassFixture<MkFwWebApplicationFactory>
{
    // «Неверный логин или пароль.» — escapes, чтобы не зависеть от encoding .cs
    private const string GenericLoginError =
        "\u041d\u0435\u0432\u0435\u0440\u043d\u044b\u0439 \u043b\u043e\u0433\u0438\u043d \u0438\u043b\u0438 \u043f\u0430\u0440\u043e\u043b\u044c.";

    private readonly MkFwWebApplicationFactory _factory;

    public AccessControlTests(MkFwWebApplicationFactory factory) => _factory = factory;

    [Fact]
    public async Task Empty_database_seeds_builtin_admin()
    {
        await using var scope = _factory.Services.CreateAsyncScope();
        var users = scope.ServiceProvider.GetRequiredService<IUserService>();
        var admin = await users.FindByLoginAsync("admin");

        Assert.NotNull(admin);
        Assert.True(admin.IsBuiltIn);
        Assert.Equal(UserRole.Admin, admin.Role);
        Assert.False(admin.IsDisabled);
    }

    [Fact]
    public async Task Login_success_sets_cookie_and_writes_audit()
    {
        await UnlockAdminAsync();

        var client = AuthTestHelper.CreateClient(_factory);
        var (response, html) = await AuthTestHelper.LoginAsync(client, "admin", "admin");

        Assert.True(
            response.StatusCode is HttpStatusCode.Redirect or HttpStatusCode.Found or HttpStatusCode.SeeOther,
            $"Ожидался redirect, получено {(int)response.StatusCode}. HTML: {(html is null ? "(null)" : HtmlDecode(html)[..Math.Min(200, html.Length)])}");
        Assert.Equal("/", response.Headers.Location?.OriginalString);

        await using var scope = _factory.Services.CreateAsyncScope();
        var audit = scope.ServiceProvider.GetRequiredService<IAuditService>();
        var rows = await audit.QueryAsync(new AuditQuery { Action = AuditActions.LoginSuccess, Actor = "admin" });
        Assert.NotEmpty(rows.Items);
    }

    [Fact]
    public async Task Login_failure_same_message_and_audit()
    {
        var client = AuthTestHelper.CreateClient(_factory);
        var missing = "missing_" + Guid.NewGuid().ToString("N")[..8];
        var (response, html) = await AuthTestHelper.LoginAsync(client, missing, "wrong-password");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.NotNull(html);
        Assert.Contains(GenericLoginError, HtmlDecode(html), StringComparison.Ordinal);

        await using var scope = _factory.Services.CreateAsyncScope();
        var users = scope.ServiceProvider.GetRequiredService<IUserService>();
        var unique = "badpass_" + Guid.NewGuid().ToString("N")[..8];
        await users.CreateAsync("admin", UserRole.Admin, unique, "Bad", UserRole.ReadOnly, "pass1");

        var (response2, html2) = await AuthTestHelper.LoginAsync(client, unique, "wrong");
        Assert.Equal(HttpStatusCode.OK, response2.StatusCode);
        Assert.NotNull(html2);
        Assert.Contains(GenericLoginError, HtmlDecode(html2), StringComparison.Ordinal);

        var audit = scope.ServiceProvider.GetRequiredService<IAuditService>();
        var rows = await audit.QueryAsync(new AuditQuery { Action = AuditActions.LoginFailure, PageSize = 50 });
        Assert.Contains(rows.Items, x => x.Target == missing || x.Target == unique);
    }

    [Fact]
    public async Task Login_lockout_after_max_failed_attempts()
    {
        await AuthTestHelper.SetSettingAsync(_factory, SettingRegistry.PanelLoginMaxFailedKey, "3");
        await AuthTestHelper.SetSettingAsync(_factory, SettingRegistry.PanelLoginLockoutMinutesKey, "5");

        await using var scope = _factory.Services.CreateAsyncScope();
        var users = scope.ServiceProvider.GetRequiredService<IUserService>();
        var unique = "lockuser_" + Guid.NewGuid().ToString("N")[..8];
        await users.CreateAsync("admin", UserRole.Admin, unique, "Lock", UserRole.ReadOnly, "pass1");

        LoginAttemptResult? last = null;
        for (var i = 0; i < 3; i++)
        {
            last = await users.TryLoginAsync(unique, "bad", "127.0.0.1");
            Assert.False(last.Succeeded);
        }

        Assert.NotNull(last);
        Assert.True(last.IsLockedOut);

        var audit = scope.ServiceProvider.GetRequiredService<IAuditService>();
        var lockRows = await audit.QueryAsync(new AuditQuery { Action = AuditActions.LoginLockout, PageSize = 50 });
        Assert.Contains(lockRows.Items, x => x.Target == unique);
    }

    [Fact]
    public async Task ReadOnly_cannot_change_setting_or_user()
    {
        await AuthTestHelper.EnsureReadOnlyUserAsync(_factory);

        await using var scope = _factory.Services.CreateAsyncScope();
        var settings = scope.ServiceProvider.GetRequiredService<ISettingsService>();
        var users = scope.ServiceProvider.GetRequiredService<IUserService>();

        await Assert.ThrowsAsync<PanelAccessException>(() =>
            settings.SetAsync(SettingRegistry.AgentPollIntervalSecondsKey, "120", "reader", UserRole.ReadOnly));

        await Assert.ThrowsAsync<PanelAccessException>(() =>
            users.CreateAsync("reader", UserRole.ReadOnly, "x", "X", UserRole.ReadOnly, "pass1"));
    }

    [Fact]
    public async Task Cannot_delete_or_demote_builtin_admin()
    {
        await using var scope = _factory.Services.CreateAsyncScope();
        var users = scope.ServiceProvider.GetRequiredService<IUserService>();
        var admin = await users.FindByLoginAsync("admin");
        Assert.NotNull(admin);

        await Assert.ThrowsAsync<UserValidationException>(() =>
            users.DeleteAsync("admin", UserRole.Admin, admin.Id));

        await Assert.ThrowsAsync<UserValidationException>(() =>
            users.ChangeRoleAsync("admin", UserRole.Admin, admin.Id, UserRole.ReadOnly));
    }

    [Fact]
    public async Task Cannot_remove_last_active_admin()
    {
        await using var scope = _factory.Services.CreateAsyncScope();
        var users = scope.ServiceProvider.GetRequiredService<IUserService>();
        var suffix = Guid.NewGuid().ToString("N")[..8];
        var extra = await users.CreateAsync("admin", UserRole.Admin, "adm2_" + suffix, "A2", UserRole.Admin, "pass1");

        await users.SetDisabledAsync("admin", UserRole.Admin, extra.Id, disabled: true);

        var builtin = await users.FindByLoginAsync("admin");
        Assert.NotNull(builtin);
        // отключённый администратор больше ничего не меняет (проверка по БД) — последнего активного не снять
        await Assert.ThrowsAsync<PanelAccessException>(() =>
            users.SetDisabledAsync("adm2_" + suffix, UserRole.Admin, builtin.Id, disabled: true));
        Assert.False((await users.FindByLoginAsync("admin"))!.IsDisabled);
    }

    [Fact]
    public async Task Panel_requires_authentication()
    {
        var client = AuthTestHelper.CreateClient(_factory);
        var response = await client.GetAsync("/");
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Contains("/login", response.Headers.Location?.OriginalString, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Health_remains_anonymous()
    {
        var client = AuthTestHelper.CreateClient(_factory);
        var response = await client.GetAsync("/health");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    private async Task UnlockAdminAsync()
    {
        await using var scope = _factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
        var admin = db.Users.FirstOrDefault(x => x.Login.ToLower() == "admin");
        if (admin is null)
        {
            return;
        }

        admin.FailedAttempts = 0;
        admin.LockedUntilUtc = null;
        await db.SaveChangesAsync();
    }
}
