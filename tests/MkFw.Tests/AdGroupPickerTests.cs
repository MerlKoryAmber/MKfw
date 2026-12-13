using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using MkFw.Server.Auth;
using MkFw.Server.Auth.Ad;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;
using MkFw.Server.Settings;
using MkFw.Server.Users;

namespace MkFw.Tests;

/// <summary>ТЗ ad-group-picker: SID/tokenGroups/перебор КД/поиск групп (не тавтологии).</summary>
public sealed class AdGroupPickerTests
{
    [Fact]
    public async Task Foreign_domain_prefix_rejected()
    {
        await using var fx = new Factory();
        fx.Ldap.Users.Add(AdTestHelpers.User("alice", "Pass1!"));
        await using var scope = fx.Services.CreateAsyncScope();
        await AdTestHelpers.ConfigureAdAsync(scope);
        // Прямой AuthenticateAsync — UserService маскирует причину общим текстом.
        var ad = scope.ServiceProvider.GetRequiredService<IAdAuthService>();

        var r = await ad.AuthenticateAsync("OTHERDOM\\alice", "Pass1!");
        Assert.False(r.Succeeded);
        Assert.Contains("управляемым доменом", r.ErrorMessageRu ?? "", StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task User_sid_outside_managed_domain_rejected()
    {
        await using var fx = new Factory();
        var u = AdTestHelpers.User("outsider", "Pass1!");
        u.ObjectSid = "S-1-5-21-999-888-777-1001"; // чужой домен
        fx.Ldap.Users.Add(u);
        await using var scope = fx.Services.CreateAsyncScope();
        await AdTestHelpers.ConfigureAdAsync(scope);
        var ad = scope.ServiceProvider.GetRequiredService<IAdAuthService>();

        var r = await ad.AuthenticateAsync("outsider", "Pass1!");
        Assert.False(r.Succeeded);
        Assert.Contains("не принадлежит управляемому домену", r.ErrorMessageRu ?? "", StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Upn_login_uses_userPrincipalName_filter()
    {
        await using var fx = new Factory();
        fx.Ldap.Users.Add(AdTestHelpers.User(
            "upnuser",
            "Pass1!",
            upn: "upnuser@example.local"));
        await using var scope = fx.Services.CreateAsyncScope();
        await AdTestHelpers.ConfigureAdAsync(scope);
        var users = scope.ServiceProvider.GetRequiredService<IUserService>();

        var r = await users.TryLoginAsync("upnuser@example.local", "Pass1!", null);
        Assert.True(r.Succeeded, r.ErrorMessage);
        Assert.NotNull(fx.Ldap.LastUserSearchFilter);
        Assert.Contains("userPrincipalName=", fx.Ldap.LastUserSearchFilter, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("sAMAccountName=", fx.Ldap.LastUserSearchFilter, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task TokenGroups_sid_maps_to_role()
    {
        await using var fx = new Factory();
        fx.Ldap.Users.Add(AdTestHelpers.User("tok", "Pass1!", [AdTestHelpers.OpsGroupSid]));
        fx.Ldap.Groups.Add(AdTestHelpers.OpsGroup());
        await using var scope = fx.Services.CreateAsyncScope();
        await AdTestHelpers.ConfigureAdAsync(scope);
        var users = scope.ServiceProvider.GetRequiredService<IUserService>();

        var r = await users.TryLoginAsync("tok", "Pass1!", null);
        Assert.True(r.Succeeded, r.ErrorMessage);
        Assert.Equal(UserRole.Operator, r.User!.Role);
        Assert.Equal("MKFW-Operators", r.User.AdMappedGroup);
    }

    [Fact]
    public void Renamed_group_same_sid_keeps_role()
    {
        var sids = new[] { AdTestHelpers.OpsGroupSid };
        var mapBefore = new List<AdGroupRoleMapping>
        {
            new()
            {
                GroupSid = AdTestHelpers.OpsGroupSid,
                GroupName = "OldName",
                Role = UserRole.Operator,
            },
        };
        var (role1, m1) = AdGroupRoleMap.Resolve(sids, mapBefore);
        Assert.Equal(UserRole.Operator, role1);
        Assert.Equal("OldName", m1);

        mapBefore[0].GroupName = "NewName";
        mapBefore[0].GroupPath = "Moved / NewName";
        var (role2, m2) = AdGroupRoleMap.Resolve(sids, mapBefore);
        Assert.Equal(UserRole.Operator, role2);
        Assert.Equal("NewName", m2);
    }

    [Fact]
    public void Mapping_without_sid_gives_no_role_fail_closed()
    {
        var sids = new[] { AdTestHelpers.OpsGroupSid };
        var legacy = AdGroupRoleMap.Parse(
            """[{"group":"CN=MKFW-Operators,OU=Groups,DC=example,DC=local","role":"Admin","matchByCn":true}]""");
        Assert.True(legacy[0].NeedsReselect);
        var (role, _) = AdGroupRoleMap.Resolve(sids, legacy);
        Assert.Null(role);
    }

    [Fact]
    public async Task Group_search_escapes_query_and_requires_settings_edit()
    {
        await using var fx = new Factory();
        fx.Ldap.Groups.Add(new FakeLdapGroup
        {
            Cn = "Ops (lab)",
            Dn = "CN=Ops (lab),OU=Groups,DC=example,DC=local",
            Sid = AdTestHelpers.DomainSid + "-2100",
            SamAccountName = "OpsLab",
            Description = "test",
        });
        await using var scope = fx.Services.CreateAsyncScope();
        await AdTestHelpers.ConfigureAdAsync(scope);
        var ad = scope.ServiceProvider.GetRequiredService<IAdAuthService>();
        var users = scope.ServiceProvider.GetRequiredService<IUserService>();
        var op = "opgs_" + Guid.NewGuid().ToString("N")[..4];
        await users.CreateAsync("admin", UserRole.Admin, op, "Op", UserRole.Operator, "Passw0rd!");

        await Assert.ThrowsAsync<PanelAccessException>(() =>
            ad.SearchGroupsAsync(op, UserRole.Operator, "Ops"));

        var shortQ = await ad.SearchGroupsAsync("admin", UserRole.Admin, "x");
        Assert.False(shortQ.Succeeded);

        var found = await ad.SearchGroupsAsync("admin", UserRole.Admin, "Ops (");
        Assert.True(found.Succeeded, found.MessageRu);
        Assert.NotNull(fx.Ldap.LastGroupSearchFilter);
        Assert.Contains("\\28", fx.Ldap.LastGroupSearchFilter, StringComparison.Ordinal);
        Assert.DoesNotContain("Ops (", fx.Ldap.LastGroupSearchFilter, StringComparison.Ordinal);
        Assert.Contains(found.Items, i => i.Name.Contains("Ops", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task Dc_failover_unavailable_then_ok_bad_password_not_unavailable()
    {
        await using var fx = new Factory();
        fx.Ldap.UnavailableHosts.Add("dc1.example.local");
        fx.Ldap.Users.Add(AdTestHelpers.User("failov", "GoodPass1!"));
        await using var scope = fx.Services.CreateAsyncScope();
        await AdTestHelpers.ConfigureAdAsync(scope, servers: "dc1.example.local\ndc2.example.local");
        var users = scope.ServiceProvider.GetRequiredService<IUserService>();
        fx.Ldap.BindHosts.Clear();

        var ok = await users.TryLoginAsync("failov", "GoodPass1!", null);
        Assert.True(ok.Succeeded, ok.ErrorMessage);
        Assert.Contains("dc1.example.local", fx.Ldap.BindHosts, StringComparer.OrdinalIgnoreCase);
        Assert.Contains("dc2.example.local", fx.Ldap.BindHosts, StringComparer.OrdinalIgnoreCase);

        fx.Ldap.BindHosts.Clear();
        var ad = scope.ServiceProvider.GetRequiredService<IAdAuthService>();
        var bad = await ad.AuthenticateAsync("failov", "Wrong!");
        Assert.False(bad.Succeeded);
        Assert.DoesNotContain("недоступен", bad.ErrorMessageRu ?? "", StringComparison.OrdinalIgnoreCase);
        Assert.Contains("парол", bad.ErrorMessageRu ?? "", StringComparison.OrdinalIgnoreCase);
        // На доступном КД отклонили пароль — не маскируем под «недоступен».
        Assert.Contains(fx.Ldap.BindHosts, h => h.Equals("dc2.example.local", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task Migrates_ad_server_to_ad_servers()
    {
        await using var fx = new Factory();
        await using var scope = fx.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
        db.Settings.Add(new Setting
        {
            Key = AdSettingsMigrator.LegacyAdServerKey,
            Value = "legacy-dc.example.local",
            UpdatedAtUtc = DateTimeOffset.UtcNow,
            UpdatedBy = "test",
        });
        db.Settings.Add(new Setting
        {
            Key = AdSettingsMigrator.LegacyAdUserFilterKey,
            Value = "(sAMAccountName={0})",
            UpdatedAtUtc = DateTimeOffset.UtcNow,
            UpdatedBy = "test",
        });
        await db.SaveChangesAsync();

        await AdSettingsMigrator.MigrateAsync(db);

        Assert.Null(await db.Settings.AsNoTracking()
            .FirstOrDefaultAsync(x => x.Key == AdSettingsMigrator.LegacyAdServerKey));
        Assert.Null(await db.Settings.AsNoTracking()
            .FirstOrDefaultAsync(x => x.Key == AdSettingsMigrator.LegacyAdUserFilterKey));
        var servers = await db.Settings.AsNoTracking()
            .FirstOrDefaultAsync(x => x.Key == SettingRegistry.AdServersKey);
        Assert.NotNull(servers);
        Assert.Equal("legacy-dc.example.local", servers.Value);
    }

    [Fact]
    public async Task Domain_admins_rid512_grants_admin_when_enabled()
    {
        await using var fx = new Factory();
        var daSid = AdTestHelpers.DomainSid + "-512";
        fx.Ldap.Users.Add(AdTestHelpers.User("da", "Pass1!", [daSid]));
        await using var scope = fx.Services.CreateAsyncScope();
        await AdTestHelpers.ConfigureAdAsync(scope, mapJson: "[]", domainAdminsAreAdmins: true);
        var users = scope.ServiceProvider.GetRequiredService<IUserService>();

        var r = await users.TryLoginAsync("da", "Pass1!", null);
        Assert.True(r.Succeeded, r.ErrorMessage);
        Assert.Equal(UserRole.Admin, r.User!.Role);
    }

    [Fact]
    public void SidInDomain_and_BaseDnFromDomain()
    {
        Assert.True(AdLoginRules.SidInDomain(AdTestHelpers.DomainSid + "-1101", AdTestHelpers.DomainSid));
        Assert.False(AdLoginRules.SidInDomain(AdTestHelpers.DomainSid, AdTestHelpers.DomainSid));
        Assert.False(AdLoginRules.SidInDomain("S-1-5-21-1-2-3-4", AdTestHelpers.DomainSid));
        Assert.Equal("DC=corp,DC=example,DC=local", AdLoginRules.BaseDnFromDomain("corp.example.local"));
    }

    private sealed class Factory : MkFwWebApplicationFactory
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
