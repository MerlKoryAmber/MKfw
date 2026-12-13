using System.DirectoryServices.Protocols;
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

/// <summary>Раунд 2 AD group picker — находки аудита (каждый тест падает без исправления).</summary>
public sealed class AdGroupPickerRound2Tests
{
    [Fact]
    public async Task C1_Upn_collision_does_not_hijack_other_panel_user()
    {
        await using var fx = new Factory();
        var petrovSid = AdTestHelpers.DomainSid + "-5001";
        var ivanovSid = AdTestHelpers.DomainSid + "-5002";
        fx.Ldap.Users.Add(AdTestHelpers.User(
            "a.petrov",
            "PetrovPass1!",
            [AdTestHelpers.AdminsGroupSid],
            upn: "real.petrov@example.local",
            objectSid: petrovSid));
        fx.Ldap.Users.Add(AdTestHelpers.User(
            "ivanov",
            "IvanovPass1!",
            [AdTestHelpers.OpsGroupSid],
            upn: "a.petrov@corp.com",
            objectSid: ivanovSid));
        fx.Ldap.Groups.Add(AdTestHelpers.AdminsGroup());
        fx.Ldap.Groups.Add(AdTestHelpers.OpsGroup());

        await using var scope = fx.Services.CreateAsyncScope();
        await AdTestHelpers.ConfigureAdAsync(scope, mapJson: AdTestHelpers.AdminsAndOpsMapJson());
        var users = scope.ServiceProvider.GetRequiredService<IUserService>();
        var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();

        // В панели уже есть a.petrov (Admin) — как после нормального входа.
        db.Users.Add(new User
        {
            Id = Guid.NewGuid(),
            Login = "a.petrov",
            DisplayName = "Petrov",
            PasswordHash = AdAuthService.UnusablePasswordHash,
            Role = UserRole.Admin,
            AuthSource = UserAuthSource.ActiveDirectory,
            AdObjectSid = petrovSid,
            AdMappedGroup = "MKFW-Admins",
            CreatedAtUtc = DateTimeOffset.UtcNow,
        });
        await db.SaveChangesAsync();

        // Атака: UPN a.petrov@corp.com → учётка ivanov (Operator).
        var attack = await users.TryLoginAsync("a.petrov@corp.com", "IvanovPass1!", "10.0.0.40");
        Assert.True(attack.Succeeded, attack.ErrorMessage);
        Assert.Equal("ivanov", attack.User!.Login, StringComparer.OrdinalIgnoreCase);
        Assert.Equal(UserRole.Operator, attack.User.Role);
        Assert.Equal(ivanovSid, attack.User.AdObjectSid);

        var petrov = await db.Users.AsNoTracking()
            .FirstAsync(x => x.Login.ToLower() == "a.petrov");
        Assert.Equal(UserRole.Admin, petrov.Role);
        Assert.Equal(petrovSid, petrov.AdObjectSid);
    }

    [Fact]
    public async Task C1_Refresh_looks_up_by_object_sid_not_sam()
    {
        await using var fx = new Factory();
        var sid = AdTestHelpers.DomainSid + "-6100";
        var ldapUser = AdTestHelpers.User("keepsam", "x", [AdTestHelpers.OpsGroupSid], objectSid: sid);
        fx.Ldap.Users.Add(ldapUser);
        fx.Ldap.Groups.Add(AdTestHelpers.OpsGroup());

        await using var scope = fx.Services.CreateAsyncScope();
        await AdTestHelpers.ConfigureAdAsync(scope);
        var users = scope.ServiceProvider.GetRequiredService<IUserService>();
        var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();

        var panel = new User
        {
            Id = Guid.NewGuid(),
            Login = "keepsam",
            DisplayName = "Keep",
            PasswordHash = AdAuthService.UnusablePasswordHash,
            Role = UserRole.Operator,
            AuthSource = UserAuthSource.ActiveDirectory,
            AdObjectSid = sid,
            AdUserDn = ldapUser.Dn,
            CreatedAtUtc = DateTimeOffset.UtcNow,
        };
        db.Users.Add(panel);
        await db.SaveChangesAsync();

        var ok = await users.RefreshAdSessionAsync(panel);
        Assert.True(ok);
        Assert.NotNull(fx.Ldap.LastUserSearchFilter);
        Assert.Contains("objectSid=", fx.Ldap.LastUserSearchFilter, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("sAMAccountName=", fx.Ldap.LastUserSearchFilter, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task C1_L3_Recreated_account_same_sam_different_sid_no_session_inherit()
    {
        await using var fx = new Factory();
        var oldSid = AdTestHelpers.DomainSid + "-7001";
        var newSid = AdTestHelpers.DomainSid + "-7002";
        fx.Ldap.Users.Add(AdTestHelpers.User("rebirth", "NewPass1!", [AdTestHelpers.OpsGroupSid], objectSid: newSid));
        fx.Ldap.Groups.Add(AdTestHelpers.OpsGroup());

        await using var scope = fx.Services.CreateAsyncScope();
        await AdTestHelpers.ConfigureAdAsync(scope);
        var users = scope.ServiceProvider.GetRequiredService<IUserService>();
        var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();

        db.Users.Add(new User
        {
            Id = Guid.NewGuid(),
            Login = "rebirth",
            DisplayName = "Old",
            PasswordHash = AdAuthService.UnusablePasswordHash,
            Role = UserRole.Admin,
            AuthSource = UserAuthSource.ActiveDirectory,
            AdObjectSid = oldSid,
            AdMappedGroup = "MKFW-Admins",
            CreatedAtUtc = DateTimeOffset.UtcNow,
        });
        await db.SaveChangesAsync();

        var login = await users.TryLoginAsync("rebirth", "NewPass1!", null);
        Assert.False(login.Succeeded);
        Assert.Contains("друго", login.ErrorMessage ?? "", StringComparison.OrdinalIgnoreCase);

        var still = await db.Users.AsNoTracking().FirstAsync(x => x.Login.ToLower() == "rebirth");
        Assert.Equal(UserRole.Admin, still.Role);
        Assert.Equal(oldSid, still.AdObjectSid);
    }

    [Fact]
    public async Task M1_Lockout_shared_across_login_forms_via_sid_non_ascii_rejected()
    {
        await using var fx = new Factory();
        fx.Ldap.Users.Add(AdTestHelpers.User(
            "ivanov",
            "Good1!",
            [AdTestHelpers.OpsGroupSid],
            upn: "ivanov@corp"));
        await using var scope = fx.Services.CreateAsyncScope();
        await AdTestHelpers.ConfigureAdAsync(scope, domain: "corp");
        var settings = scope.ServiceProvider.GetRequiredService<ISettingsService>();
        await settings.SetAsync(SettingRegistry.PanelLoginMaxFailedKey, "3", "admin", UserRole.Admin);
        await settings.SetAsync(SettingRegistry.AdDomainKey, "corp", "admin", UserRole.Admin);
        var users = scope.ServiceProvider.GetRequiredService<IUserService>();

        var nonAscii = await users.TryLoginAsync("ıvanov", "bad", "10.0.0.8");
        Assert.False(nonAscii.Succeeded);
        Assert.Contains("ASCII", nonAscii.ErrorMessage ?? "", StringComparison.OrdinalIgnoreCase);

        Assert.False((await users.TryLoginAsync("IVANOV", "bad", "10.0.0.8")).Succeeded);
        Assert.False((await users.TryLoginAsync("ivanov@corp", "bad", "10.0.0.8")).Succeeded);
        var third = await users.TryLoginAsync(@"CORP\ivanov", "bad", "10.0.0.8");
        Assert.False(third.Succeeded);

        var bindsBefore = fx.Ldap.BindCallCount;
        // Четвёртая форма / повтор — уже lock по SID, без user-bind пароля.
        var locked = await users.TryLoginAsync("IVANOV", "bad", "10.0.0.8");
        Assert.True(locked.IsLockedOut);
        Assert.True(fx.Ldap.BindCallCount <= bindsBefore + 2); // сервисный поиск возможен, user-bind пароля — нет
    }

    [Fact]
    public async Task M2_Stop_dc_failover_on_invalid_credentials()
    {
        await using var fx = new Factory();
        fx.Ldap.Users.Add(AdTestHelpers.User("multi", "GoodPass1!"));
        await using var scope = fx.Services.CreateAsyncScope();
        await AdTestHelpers.ConfigureAdAsync(scope, servers: "dc1.example.local\ndc2.example.local");
        var ad = scope.ServiceProvider.GetRequiredService<IAdAuthService>();
        fx.Ldap.BindHosts.Clear();

        var bad = await ad.AuthenticateAsync("multi", "Wrong!", null);
        Assert.False(bad.Succeeded);

        var userHosts = new List<string>();
        for (var i = 0; i < fx.Ldap.BindHosts.Count; i++)
        {
            if (!string.Equals(fx.Ldap.BindIdentities[i], fx.Ldap.ServiceBindIdentity, StringComparison.OrdinalIgnoreCase))
            {
                userHosts.Add(fx.Ldap.BindHosts[i]);
            }
        }

        Assert.Single(userHosts);
        Assert.Equal("dc1.example.local", userHosts[0], StringComparer.OrdinalIgnoreCase);
        Assert.DoesNotContain(userHosts, h => h.Equals("dc2.example.local", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void M3_DirectoryAttribute_objectSid_via_bytes_not_utf8()
    {
        // S-1-5-32-544 (BUILTIN\Administrators)
        var builtin = SidCodec.ToBytes("S-1-5-32-544")!;
        var attr = new DirectoryAttribute("objectSid", builtin);
        var values = LdapAttributeReader.ReadValues(attr);
        Assert.Single(values);
        Assert.Equal("S-1-5-32-544", values[0], StringComparer.OrdinalIgnoreCase);

        // Доменный SID, байты которого валидны как UTF-8 (не должны декодироваться как строка).
        var domainSid = "S-1-5-21-1111111111-2222222222-3333333333";
        var domainBytes = SidCodec.ToBytes(domainSid)!;
        var attr2 = new DirectoryAttribute("objectSid", domainBytes);
        var values2 = LdapAttributeReader.ReadValues(attr2);
        Assert.Equal(domainSid, values2[0], StringComparer.OrdinalIgnoreCase);
        // UTF-8 «разбор» тех же байт ≠ SID-строка
        var asUtf8 = System.Text.Encoding.UTF8.GetString(domainBytes);
        Assert.NotEqual(domainSid, asUtf8, StringComparer.OrdinalIgnoreCase);
    }

    [Fact]
    public void M4_Domain_admins_only_managed_domain_sid_512()
    {
        var map = Array.Empty<AdGroupRoleMapping>();
        var foreign512 = "S-1-5-21-9-8-7-512";
        var (off, _) = AdGroupRoleMap.Resolve(
            [AdTestHelpers.DomainSid + "-512"], map, domainAdminsAreAdmins: false, domainSid: AdTestHelpers.DomainSid);
        Assert.Null(off);

        var (foreign, _) = AdGroupRoleMap.Resolve(
            [foreign512], map, domainAdminsAreAdmins: true, domainSid: AdTestHelpers.DomainSid);
        Assert.Null(foreign);

        var (ok, matched) = AdGroupRoleMap.Resolve(
            [AdTestHelpers.DomainSid + "-512"], map, domainAdminsAreAdmins: true, domainSid: AdTestHelpers.DomainSid);
        Assert.Equal(UserRole.Admin, ok);
        Assert.Equal("Domain Admins", matched);
    }

    [Fact]
    public void L1_BaseDn_must_match_or_lie_under_domain()
    {
        Assert.Null(AdLoginRules.ValidateBaseDnForDomain("example.local", "DC=example,DC=local"));
        Assert.Null(AdLoginRules.ValidateBaseDnForDomain("example.local", "OU=Users,DC=example,DC=local"));
        Assert.NotNull(AdLoginRules.ValidateBaseDnForDomain("example.local", "DC=other,DC=local"));
    }

    [Fact]
    public void L2_Ou_base_dn_detected()
    {
        Assert.False(AdLoginRules.IsOuBaseDn("example.local", "DC=example,DC=local"));
        Assert.True(AdLoginRules.IsOuBaseDn("example.local", "OU=Users,DC=example,DC=local"));
    }

    [Fact]
    public async Task L4_Size_limit_message_not_unavailable()
    {
        await using var fx = new Factory();
        for (var i = 0; i < 60; i++)
        {
            fx.Ldap.Groups.Add(new FakeLdapGroup
            {
                Cn = $"Group{i:D2}",
                Dn = $"CN=Group{i:D2},OU=Groups,DC=example,DC=local",
                Sid = AdTestHelpers.DomainSid + "-" + (3000 + i),
                SamAccountName = $"Group{i:D2}",
            });
        }

        fx.Ldap.SimulateSizeLimitExceeded = true;
        await using var scope = fx.Services.CreateAsyncScope();
        await AdTestHelpers.ConfigureAdAsync(scope);
        var ad = scope.ServiceProvider.GetRequiredService<IAdAuthService>();

        var found = await ad.SearchGroupsAsync("admin", UserRole.Admin, "Group");
        Assert.False(found.Succeeded);
        Assert.Contains("уточните запрос", found.MessageRu, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("недоступен", found.MessageRu, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void SidCodec_known_vectors_roundtrip()
    {
        var vectors = new[]
        {
            "S-1-5-32-544",
            "S-1-5-21-1111111111-2222222222-3333333333",
            "S-1-5-21-1111111111-2222222222-3333333333-512",
            "S-1-1-0",
        };

        foreach (var sid in vectors)
        {
            var bytes = SidCodec.ToBytes(sid);
            Assert.NotNull(bytes);
            var back = SidCodec.ToString(bytes);
            Assert.Equal(sid, back, StringComparer.OrdinalIgnoreCase);
            var hex = SidCodec.ToLdapFilterHex(sid);
            Assert.NotNull(hex);
            Assert.StartsWith("\\", hex);
        }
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
