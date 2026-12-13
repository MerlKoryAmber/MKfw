using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using MkFw.Server.Agents;
using MkFw.Server.Agents.Apply;
using MkFw.Server.Audit;
using MkFw.Server.Auth;
using MkFw.Server.Auth.Ad;
using MkFw.Server.Data.Entities;
using MkFw.Server.Settings;
using MkFw.Server.Users;

namespace MkFw.Tests;

public sealed class Stage5bAccessTests
{
    [Theory]
    [InlineData("admin*", "admin\\2a")]
    [InlineData("a(b)", "a\\28b\\29")]
    [InlineData("x\\y", "x\\5cy")]
    [InlineData("ok", "ok")]
    public void LdapFilterEscape_RFC4515(string input, string expectedContains)
    {
        var escaped = LdapFilterEscape.Escape(input);
        Assert.Contains(expectedContains, escaped, StringComparison.Ordinal);
        Assert.DoesNotContain("*", escaped.Replace("\\2a", "", StringComparison.Ordinal), StringComparison.Ordinal);
    }

    [Fact]
    public void PanelPermissions_matrix_by_role()
    {
        // таблица роль × право
        Assert.True(PanelPermissions.Has(UserRole.Admin, PanelPermissions.UsersManage));
        Assert.True(PanelPermissions.Has(UserRole.Admin, PanelPermissions.SettingsEdit));
        Assert.True(PanelPermissions.Has(UserRole.Operator, PanelPermissions.HostsEdit));
        Assert.True(PanelPermissions.Has(UserRole.Operator, PanelPermissions.HostsRevoke));
        Assert.True(PanelPermissions.Has(UserRole.Operator, PanelPermissions.ApplyRequest));
        Assert.True(PanelPermissions.Has(UserRole.Operator, PanelPermissions.PoliciesEdit));
        Assert.True(PanelPermissions.Has(UserRole.Operator, PanelPermissions.TokensManage));
        Assert.False(PanelPermissions.Has(UserRole.Operator, PanelPermissions.UsersManage));
        Assert.False(PanelPermissions.Has(UserRole.Operator, PanelPermissions.SettingsEdit));
        Assert.True(PanelPermissions.Has(UserRole.ReadOnly, PanelPermissions.AuditRead));
        Assert.False(PanelPermissions.Has(UserRole.ReadOnly, PanelPermissions.HostsEdit));
        Assert.True(PanelPermissions.Has(UserRole.Auditor, PanelPermissions.AuditRead));
        Assert.False(PanelPermissions.Has(UserRole.Auditor, PanelPermissions.HostsEdit));
        Assert.False(PanelPermissions.Has(UserRole.Auditor, PanelPermissions.UsersManage));
    }

    [Fact]
    public async Task Service_methods_respect_role_matrix()
    {
        await using var fx = new Stage5bFactory();
        await using var scope = fx.Services.CreateAsyncScope();
        var users = scope.ServiceProvider.GetRequiredService<IUserService>();
        var settings = scope.ServiceProvider.GetRequiredService<ISettingsService>();
        var tokens = scope.ServiceProvider.GetRequiredService<EnrollTokenService>();
        var objects = scope.ServiceProvider.GetRequiredService<NetObjectService>();

        var opLogin = "op_" + Guid.NewGuid().ToString("N")[..6];
        var audLogin = "aud_" + Guid.NewGuid().ToString("N")[..6];
        await users.CreateAsync("admin", UserRole.Admin, opLogin, "Op", UserRole.Operator, "Passw0rd!");
        await users.CreateAsync("admin", UserRole.Admin, audLogin, "Aud", UserRole.Auditor, "Passw0rd!");

        // Оператор — объекты ок, настройки нет
        await objects.CreateAsync("obj-" + Guid.NewGuid().ToString("N")[..4], NetObjectKind.Addresses, "10.0.0.5", null, opLogin, UserRole.Operator);
        await Assert.ThrowsAsync<PanelAccessException>(() =>
            settings.SetAsync(SettingRegistry.AgentPollIntervalSecondsKey, "120", opLogin, UserRole.Operator));

        // Аудитор — ничего из изменений
        await Assert.ThrowsAsync<PanelAccessException>(() =>
            objects.CreateAsync("x", NetObjectKind.Addresses, "10.0.0.6", null, audLogin, UserRole.Auditor));
        await Assert.ThrowsAsync<PanelAccessException>(() =>
            tokens.CreateAsync(audLogin, UserRole.Auditor, EnrollTokenKind.Single, "t", null, null));

        // Наблюдатель — как раньше
        await AuthTestHelper.EnsureReadOnlyUserAsync(fx);
        await Assert.ThrowsAsync<PanelAccessException>(() =>
            settings.SetAsync(SettingRegistry.AgentPollIntervalSecondsKey, "130", "reader", UserRole.ReadOnly));
    }

    [Fact]
    public async Task Ad_login_provisions_user_and_maps_role()
    {
        await using var fx = new Stage5bFactory();
        var ldap = fx.Ldap;
        ldap.Users.Add(new FakeLdapUser
        {
            SamAccountName = "adops",
            Dn = "CN=adops,OU=Users,DC=example,DC=local",
            Password = "AdPass1!",
            DisplayName = "AD Operator",
            MemberOf = ["CN=MKFW-Operators,OU=Groups,DC=example,DC=local"],
        });
        ldap.Groups.Add(new FakeLdapGroup
        {
            Cn = "MKFW-Operators",
            Dn = "CN=MKFW-Operators,OU=Groups,DC=example,DC=local",
            MemberDns = ["CN=adops,OU=Users,DC=example,DC=local"],
        });

        await using var scope = fx.Services.CreateAsyncScope();
        await ConfigureAdAsync(scope, mapJson: """[{"group":"CN=MKFW-Operators,OU=Groups,DC=example,DC=local","role":"Operator"}]""");

        var users = scope.ServiceProvider.GetRequiredService<IUserService>();
        var result = await users.TryLoginAsync("EXAMPLE\\adops", "AdPass1!", "127.0.0.1");
        Assert.True(result.Succeeded, result.ErrorMessage);
        Assert.NotNull(result.User);
        Assert.Equal(UserRole.Operator, result.User.Role);
        Assert.Equal(UserAuthSource.ActiveDirectory, result.User.AuthSource);

        var audit = scope.ServiceProvider.GetRequiredService<IAuditService>();
        var rows = await audit.QueryAsync(new AuditQuery { Action = AuditActions.LoginSuccess, Actor = "adops" });
        Assert.Contains(rows.Items, x => x.After != null && x.After.Contains("AD", StringComparison.Ordinal));
        Assert.DoesNotContain(rows.Items, x => (x.After ?? "").Contains("AdPass", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Ad_empty_password_rejected_and_no_group_denied()
    {
        await using var fx = new Stage5bFactory();
        fx.Ldap.Users.Add(new FakeLdapUser
        {
            SamAccountName = "nogroup",
            Dn = "CN=nogroup,OU=Users,DC=example,DC=local",
            Password = "x",
            DisplayName = "No Group",
            MemberOf = ["CN=Other,OU=Groups,DC=example,DC=local"],
        });

        await using var scope = fx.Services.CreateAsyncScope();
        await ConfigureAdAsync(scope, mapJson: """[{"group":"CN=MKFW-Operators,OU=Groups,DC=example,DC=local","role":"Operator"}]""");
        var users = scope.ServiceProvider.GetRequiredService<IUserService>();

        var empty = await users.TryLoginAsync("nogroup", "", "127.0.0.1");
        Assert.False(empty.Succeeded);

        var noMap = await users.TryLoginAsync("nogroup", "x", "127.0.0.1");
        Assert.False(noMap.Succeeded);
        Assert.Contains("сопоставленной группы", noMap.ErrorMessage, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Ad_unavailable_local_login_still_works()
    {
        await using var fx = new Stage5bFactory();
        fx.Ldap.ThrowUnavailable = true;
        await using var scope = fx.Services.CreateAsyncScope();
        await ConfigureAdAsync(scope, mapJson: "[]");
        var users = scope.ServiceProvider.GetRequiredService<IUserService>();
        var local = await users.TryLoginAsync("admin", "admin", "127.0.0.1");
        Assert.True(local.Succeeded, local.ErrorMessage);
    }

    [Fact]
    public async Task Bind_password_secret_not_written_to_audit_or_getstring_plaintext_path()
    {
        await using var fx = new Stage5bFactory();
        await using var scope = fx.Services.CreateAsyncScope();
        var settings = scope.ServiceProvider.GetRequiredService<ISettingsService>();
        var audit = scope.ServiceProvider.GetRequiredService<IAuditService>();
        var secrets = scope.ServiceProvider.GetRequiredService<ISettingSecretProtector>();

        await settings.SetAsync(SettingRegistry.AdBindPasswordKey, "SuperSecret-Bind!", "admin", UserRole.Admin);
        var stored = await settings.GetStringAsync(SettingRegistry.AdBindPasswordKey);
        Assert.DoesNotContain("SuperSecret", stored, StringComparison.Ordinal);
        Assert.True(secrets.LooksProtected(stored));
        Assert.Equal("SuperSecret-Bind!", secrets.Unprotect(stored));

        var rows = await audit.QueryAsync(new AuditQuery { Action = AuditActions.SettingChange, Target = SettingRegistry.AdBindPasswordKey });
        Assert.NotEmpty(rows.Items);
        Assert.All(rows.Items, r =>
        {
            Assert.DoesNotContain("SuperSecret", r.Before ?? "", StringComparison.Ordinal);
            Assert.DoesNotContain("SuperSecret", r.After ?? "", StringComparison.Ordinal);
            Assert.Equal("задан", r.After);
        });
    }

    [Fact]
    public async Task Ad_role_downgrade_on_refresh_invalidates_stamp()
    {
        await using var fx = new Stage5bFactory();
        var ldap = fx.Ldap;
        ldap.Users.Add(new FakeLdapUser
        {
            SamAccountName = "adem",
            Dn = "CN=adem,OU=Users,DC=example,DC=local",
            Password = "AdPass1!",
            DisplayName = "AD Admin",
            MemberOf = ["CN=MKFW-Admins,OU=Groups,DC=example,DC=local"],
        });
        ldap.Groups.Add(new FakeLdapGroup
        {
            Cn = "MKFW-Admins",
            Dn = "CN=MKFW-Admins,OU=Groups,DC=example,DC=local",
        });

        await using var scope = fx.Services.CreateAsyncScope();
        await ConfigureAdAsync(scope, """[{"group":"CN=MKFW-Admins,OU=Groups,DC=example,DC=local","role":"Admin"},{"group":"CN=MKFW-Operators,OU=Groups,DC=example,DC=local","role":"Operator"}]""");
        var users = scope.ServiceProvider.GetRequiredService<IUserService>();
        var login = await users.TryLoginAsync("adem", "AdPass1!", null);
        Assert.True(login.Succeeded);
        Assert.Equal(UserRole.Admin, login.User!.Role);
        var stampBefore = PanelClaims.BuildStamp(login.User);

        // сняли из админов, оставили в операторах
        ldap.Users[0].MemberOf.Clear();
        ldap.Users[0].MemberOf.Add("CN=MKFW-Operators,OU=Groups,DC=example,DC=local");
        ldap.Groups.Add(new FakeLdapGroup
        {
            Cn = "MKFW-Operators",
            Dn = "CN=MKFW-Operators,OU=Groups,DC=example,DC=local",
        });

        var dbUser = await users.GetByIdAsync(login.User.Id);
        Assert.NotNull(dbUser);
        var keep = await users.RefreshAdSessionAsync(dbUser);
        Assert.True(keep);
        dbUser = await users.GetByIdAsync(login.User.Id);
        Assert.Equal(UserRole.Operator, dbUser!.Role);
        Assert.NotEqual(stampBefore, PanelClaims.BuildStamp(dbUser));
    }

    [Fact]
    public async Task Local_login_wins_over_same_ad_sam()
    {
        await using var fx = new Stage5bFactory();
        fx.Ldap.Users.Add(new FakeLdapUser
        {
            SamAccountName = "clash",
            Dn = "CN=clash,OU=Users,DC=example,DC=local",
            Password = "AdOnly!",
            DisplayName = "AD Clash",
            MemberOf = ["CN=MKFW-Operators,OU=Groups,DC=example,DC=local"],
        });
        await using var scope = fx.Services.CreateAsyncScope();
        await ConfigureAdAsync(scope, """[{"group":"CN=MKFW-Operators,OU=Groups,DC=example,DC=local","role":"Operator"}]""");
        var users = scope.ServiceProvider.GetRequiredService<IUserService>();
        await users.CreateAsync("admin", UserRole.Admin, "clash", "Local", UserRole.ReadOnly, "Local1!");

        var viaLocal = await users.TryLoginAsync("clash", "Local1!", null);
        Assert.True(viaLocal.Succeeded);
        Assert.Equal(UserAuthSource.Local, viaLocal.User!.AuthSource);
        Assert.Equal(UserRole.ReadOnly, viaLocal.User.Role);

        var viaAdPass = await users.TryLoginAsync("clash", "AdOnly!", null);
        Assert.False(viaAdPass.Succeeded);
    }

    private static async Task ConfigureAdAsync(AsyncServiceScope scope, string mapJson)
    {
        var settings = scope.ServiceProvider.GetRequiredService<ISettingsService>();
        await settings.SetAsync(SettingRegistry.AdEnabledKey, "true", "admin", UserRole.Admin);
        await settings.SetAsync(SettingRegistry.AdServerKey, "dc.example.local", "admin", UserRole.Admin);
        await settings.SetAsync(SettingRegistry.AdPortKey, "636", "admin", UserRole.Admin);
        await settings.SetAsync(SettingRegistry.AdUseSslKey, "true", "admin", UserRole.Admin);
        await settings.SetAsync(SettingRegistry.AdValidateCertificateKey, "false", "admin", UserRole.Admin);
        await settings.SetAsync(SettingRegistry.AdBaseDnKey, "DC=example,DC=local", "admin", UserRole.Admin);
        await settings.SetAsync(SettingRegistry.AdBindUserKey, "CN=svc,DC=example,DC=local", "admin", UserRole.Admin);
        await settings.SetAsync(SettingRegistry.AdBindPasswordKey, "svc-secret", "admin", UserRole.Admin);
        await settings.SetAsync(SettingRegistry.AdGroupRoleMapKey, mapJson, "admin", UserRole.Admin);
    }

    private sealed class Stage5bFactory : MkFwWebApplicationFactory
    {
        public FakeLdapClient Ldap { get; } = new();

        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            base.ConfigureWebHost(builder);
            builder.ConfigureTestServices(services =>
            {
                services.RemoveAll<ILdapClient>();
                services.AddSingleton<ILdapClient>(Ldap);
            });
        }
    }
}
