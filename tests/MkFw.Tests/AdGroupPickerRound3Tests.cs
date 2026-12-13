using System.DirectoryServices.Protocols;
using System.Text;
using MkFw.Server.Auth;
using MkFw.Server.Auth.Ad;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;
using MkFw.Server.Settings;
using MkFw.Server.Users;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace MkFw.Tests;

/// <summary>Раунд 3: WhoAmI NetBIOS, SID из байт, Base DN при входе, legacy UserService.</summary>
public sealed class AdGroupPickerRound3Tests
{
    [Theory]
    [InlineData("ivanov")]
    [InlineData("ivanov@corp.local")]
    [InlineData("CORP\\ivanov")]
    [InlineData("corp.local\\ivanov")]
    public async Task N1_WhoAmI_NetBios_u_form_allows_common_logins(string loginForm)
    {
        await using var fx = new Factory();
        fx.Ldap.NetBiosName = "CORP";
        fx.Ldap.DomainFqdn = "corp.local";
        fx.Ldap.BaseDn = "DC=corp,DC=local";
        fx.Ldap.ConfigurationNamingContext = "CN=Configuration,DC=corp,DC=local";
        fx.Ldap.Users.Add(AdTestHelpers.User(
            "ivanov",
            "Secret1!",
            [AdTestHelpers.OpsGroupSid],
            upn: "ivanov@corp.local"));

        await using var scope = fx.Services.CreateAsyncScope();
        await ConfigureCorpAsync(scope);
        var users = scope.ServiceProvider.GetRequiredService<IUserService>();

        var result = await users.TryLoginAsync(loginForm, "Secret1!", "10.0.0.1");
        Assert.True(result.Succeeded, result.ErrorMessage);
        Assert.Equal("ivanov", result.User!.Login, StringComparer.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task N1_WhoAmI_wrong_sam_rejects()
    {
        await using var fx = new Factory();
        fx.Ldap.NetBiosName = "CORP";
        fx.Ldap.DomainFqdn = "corp.local";
        fx.Ldap.BaseDn = "DC=corp,DC=local";
        fx.Ldap.ConfigurationNamingContext = "CN=Configuration,DC=corp,DC=local";
        fx.Ldap.WhoAmIOverride = "u:CORP\\other";
        fx.Ldap.Users.Add(AdTestHelpers.User("ivanov", "Secret1!", [AdTestHelpers.OpsGroupSid]));

        await using var scope = fx.Services.CreateAsyncScope();
        await ConfigureCorpAsync(scope);
        var users = scope.ServiceProvider.GetRequiredService<IUserService>();
        var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();

        var result = await users.TryLoginAsync("ivanov", "Secret1!", "10.0.0.1");
        Assert.False(result.Succeeded);
        var audit = await db.AuditEntries.OrderByDescending(a => a.Id).FirstAsync();
        Assert.Contains("Who Am I", audit.After ?? "", StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task N1_WhoAmI_wrong_netbios_rejects()
    {
        await using var fx = new Factory();
        fx.Ldap.NetBiosName = "CORP";
        fx.Ldap.DomainFqdn = "corp.local";
        fx.Ldap.BaseDn = "DC=corp,DC=local";
        fx.Ldap.ConfigurationNamingContext = "CN=Configuration,DC=corp,DC=local";
        fx.Ldap.WhoAmIOverride = "u:OTHERDOM\\ivanov";
        fx.Ldap.Users.Add(AdTestHelpers.User("ivanov", "Secret1!", [AdTestHelpers.OpsGroupSid]));

        await using var scope = fx.Services.CreateAsyncScope();
        await ConfigureCorpAsync(scope);
        var users = scope.ServiceProvider.GetRequiredService<IUserService>();
        var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();

        var result = await users.TryLoginAsync("ivanov", "Secret1!", "10.0.0.1");
        Assert.False(result.Succeeded);
        var audit = await db.AuditEntries.OrderByDescending(a => a.Id).FirstAsync();
        Assert.Contains("Who Am I", audit.After ?? "", StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void N1_WhoAmIMatches_u_requires_netbios_sam()
    {
        Assert.True(AdAuthService.WhoAmIMatches(
            "u:CORP\\IVANOV", "CN=ivanov,DC=corp,DC=local", "ivanov",
            "CORP.LOCAL\\IVANOV", "corp.local", "CORP"));
        Assert.False(AdAuthService.WhoAmIMatches(
            "u:CORP\\IVANOV", "CN=ivanov,DC=corp,DC=local", "ivanov",
            "CORP.LOCAL\\IVANOV", "corp.local", netBios: null));
        Assert.False(AdAuthService.WhoAmIMatches(
            "u:CORP\\other", "CN=ivanov,DC=corp,DC=local", "ivanov",
            "CORP.LOCAL\\IVANOV", "corp.local", "CORP"));
        Assert.False(AdAuthService.WhoAmIMatches(
            "u:OTHERDOM\\ivanov", "CN=ivanov,DC=corp,DC=local", "ivanov",
            "CORP.LOCAL\\IVANOV", "corp.local", "CORP"));
        Assert.True(AdAuthService.WhoAmIMatches(
            "dn:CN=ivanov,DC=corp,DC=local", "CN=ivanov,DC=corp,DC=local", "ivanov",
            "CORP.LOCAL\\IVANOV", "corp.local", "CORP"));
    }

    [Fact]
    public void N2_objectSid_from_bytes_not_indexer_string_path()
    {
        // Domain Admins RID 512 — фиксированный вектор байт ↔ строка.
        const string domainAdminsSid = "S-1-5-21-1111111111-2222222222-3333333333-512";
        var expectedBytes = new byte[]
        {
            0x01, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05,
            0x15, 0x00, 0x00, 0x00,
            0xC7, 0x35, 0x3A, 0x42,
            0x8E, 0x6B, 0x74, 0x84,
            0x55, 0xA1, 0xAE, 0xC6,
            0x00, 0x02, 0x00, 0x00,
        };

        Assert.Equal(expectedBytes, SidCodec.ToBytes(domainAdminsSid));
        Assert.Equal(domainAdminsSid, SidCodec.ToString(expectedBytes), StringComparer.OrdinalIgnoreCase);

        // Как приходит из поиска: сырые object[] (byte[] для бинарного SID).
        object[] fromSearch = [expectedBytes];
        var viaBytes = LdapAttributeReader.ReadSidValuesFromRaw(fromSearch);
        Assert.Single(viaBytes);
        Assert.Equal(domainAdminsSid, viaBytes[0], StringComparer.OrdinalIgnoreCase);

        // Старый путь «string s => s» / UTF-8 разбор — мусор, не SID.
        var asUtf8 = Encoding.UTF8.GetString(expectedBytes);
        object[] asIndexerStrings = [asUtf8];
        var viaLegacyString = LdapAttributeReader.DecodeAsIndexerStrings(asIndexerStrings);
        Assert.Single(viaLegacyString);
        Assert.NotEqual(domainAdminsSid, viaLegacyString[0], StringComparer.OrdinalIgnoreCase);

        // DirectoryAttribute + GetValues(byte[]) — рабочий путь ReadValues.
        var attr = new DirectoryAttribute("objectSid", expectedBytes);
        var values = LdapAttributeReader.ReadValues(attr);
        Assert.Equal(domainAdminsSid, values[0], StringComparer.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task L1_BaseDn_mismatch_blocks_login_and_test_connection()
    {
        await using var fx = new Factory();
        fx.Ldap.Users.Add(AdTestHelpers.User("ivanov", "Secret1!", [AdTestHelpers.OpsGroupSid]));

        await using var scope = fx.Services.CreateAsyncScope();
        await AdTestHelpers.ConfigureAdAsync(scope, domain: "example.local");
        var settings = scope.ServiceProvider.GetRequiredService<ISettingsService>();
        // Домен example.local, Base DN чужого домена.
        await settings.SetAsync(SettingRegistry.AdBaseDnKey, "DC=other,DC=local", "admin", UserRole.Admin);

        var ad = scope.ServiceProvider.GetRequiredService<IAdAuthService>();
        var conn = await ad.TestConnectionAsync("admin", UserRole.Admin);
        Assert.False(conn.Succeeded);
        Assert.Contains("Base DN", conn.MessageRu, StringComparison.OrdinalIgnoreCase);

        var users = scope.ServiceProvider.GetRequiredService<IUserService>();
        var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
        var login = await users.TryLoginAsync("ivanov", "Secret1!", "10.0.0.1");
        Assert.False(login.Succeeded);
        var audit = await db.AuditEntries.OrderByDescending(a => a.Id).FirstAsync();
        Assert.Contains("Base DN", audit.After ?? "", StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Legacy_UserService_fills_sid_without_dead_equals_branch()
    {
        await using var fx = new Factory();
        var sid = AdTestHelpers.DomainSid + "-8801";
        fx.Ldap.Users.Add(AdTestHelpers.User("legacy", "Secret1!", [AdTestHelpers.OpsGroupSid], objectSid: sid));

        await using var scope = fx.Services.CreateAsyncScope();
        await AdTestHelpers.ConfigureAdAsync(scope);
        var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
        db.Users.Add(new User
        {
            Id = Guid.NewGuid(),
            Login = "legacy",
            DisplayName = "Legacy",
            PasswordHash = AdAuthService.UnusablePasswordHash,
            Role = UserRole.Operator,
            AuthSource = UserAuthSource.ActiveDirectory,
            AdUserDn = "CN=legacy,OU=Users,DC=example,DC=local",
            AdObjectSid = null,
            IsBuiltIn = false,
            MustChangePassword = false,
            IsDisabled = false,
            CreatedAtUtc = DateTimeOffset.UtcNow,
        });
        await db.SaveChangesAsync();

        var users = scope.ServiceProvider.GetRequiredService<IUserService>();
        var result = await users.TryLoginAsync("legacy", "Secret1!", "10.0.0.1");
        Assert.True(result.Succeeded, result.ErrorMessage);

        var stored = await db.Users.AsNoTracking().SingleAsync(u => u.Login == "legacy");
        Assert.Equal(sid, stored.AdObjectSid, StringComparer.OrdinalIgnoreCase);
    }

    private static async Task ConfigureCorpAsync(AsyncServiceScope scope)
    {
        await AdTestHelpers.ConfigureAdAsync(scope, domain: "corp.local");
        var settings = scope.ServiceProvider.GetRequiredService<ISettingsService>();
        await settings.SetAsync(SettingRegistry.AdBaseDnKey, "DC=corp,DC=local", "admin", UserRole.Admin);
        var ldap = scope.ServiceProvider.GetRequiredService<ILdapClient>() as FakeLdapClient;
        Assert.NotNull(ldap);
        ldap.BaseDn = "DC=corp,DC=local";
        ldap.DomainFqdn = "corp.local";
        ldap.NetBiosName = "CORP";
        ldap.ConfigurationNamingContext = "CN=Configuration,DC=corp,DC=local";
        ldap.ServiceBindIdentity = "CN=svc,DC=corp,DC=local";
        await settings.SetAsync(SettingRegistry.AdBindUserKey, "CN=svc,DC=corp,DC=local", "admin", UserRole.Admin);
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
