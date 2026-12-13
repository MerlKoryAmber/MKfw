using MkFw.Server.Auth;
using MkFw.Server.Auth.Ad;
using MkFw.Server.Data.Entities;
using MkFw.Server.Settings;
using Microsoft.Extensions.DependencyInjection;

namespace MkFw.Tests;

internal static class AdTestHelpers
{
    public const string DomainSid = FakeLdapClient.DefaultDomainSid;
    public const string OpsGroupSid = DomainSid + "-2001";
    public const string AdminsGroupSid = DomainSid + "-2002";
    public const string OpsDn = "CN=MKFW-Operators,OU=Groups,DC=example,DC=local";
    public const string AdminsDn = "CN=MKFW-Admins,OU=Groups,DC=example,DC=local";

    public static string OpsMapJson(UserRole role = UserRole.Operator) =>
        $$"""[{"groupSid":"{{OpsGroupSid}}","groupName":"MKFW-Operators","groupPath":"Groups / MKFW-Operators","role":"{{role}}"}]""";

    public static string AdminsAndOpsMapJson() =>
        $$"""[{"groupSid":"{{AdminsGroupSid}}","groupName":"MKFW-Admins","role":"Admin"},{"groupSid":"{{OpsGroupSid}}","groupName":"MKFW-Operators","role":"Operator"}]""";

    public static FakeLdapUser User(
        string sam,
        string password,
        IEnumerable<string>? tokenGroupSids = null,
        string? upn = null,
        string? objectSid = null) => new()
    {
        SamAccountName = sam,
        Dn = $"CN={sam},OU=Users,DC=example,DC=local",
        Password = password,
        DisplayName = sam,
        UserPrincipalName = upn,
        ObjectSid = objectSid ?? DomainSid + "-1" + Math.Abs(sam.GetHashCode() % 10000),
        TokenGroupSids = tokenGroupSids?.ToList() ?? [OpsGroupSid],
    };

    public static FakeLdapGroup OpsGroup() => new()
    {
        Cn = "MKFW-Operators",
        Dn = OpsDn,
        Sid = OpsGroupSid,
        SamAccountName = "MKFW-Operators",
        Description = "Operators",
    };

    public static FakeLdapGroup AdminsGroup() => new()
    {
        Cn = "MKFW-Admins",
        Dn = AdminsDn,
        Sid = AdminsGroupSid,
        SamAccountName = "MKFW-Admins",
    };

    public static async Task ConfigureAdAsync(
        AsyncServiceScope scope,
        string? mapJson = null,
        string servers = "dc.example.local",
        string domain = "example.local",
        bool domainAdminsAreAdmins = false)
    {
        var settings = scope.ServiceProvider.GetRequiredService<ISettingsService>();
        await settings.SetAsync(SettingRegistry.AdEnabledKey, "true", "admin", UserRole.Admin);
        await settings.SetAsync(SettingRegistry.AdDomainKey, domain, "admin", UserRole.Admin);
        await settings.SetAsync(SettingRegistry.AdServersKey, servers, "admin", UserRole.Admin);
        await settings.SetAsync(SettingRegistry.AdPortKey, "636", "admin", UserRole.Admin);
        await settings.SetAsync(SettingRegistry.AdUseSslKey, "true", "admin", UserRole.Admin);
        await settings.SetAsync(SettingRegistry.AdValidateCertificateKey, "false", "admin", UserRole.Admin);
        await settings.SetAsync(SettingRegistry.AdBaseDnKey, "DC=example,DC=local", "admin", UserRole.Admin);
        await settings.SetAsync(SettingRegistry.AdBindUserKey, "CN=svc,DC=example,DC=local", "admin", UserRole.Admin);
        await settings.SetAsync(SettingRegistry.AdBindPasswordKey, "svc-secret", "admin", UserRole.Admin);
        await settings.SetAsync(
            SettingRegistry.AdDomainAdminsAreAdminsKey,
            domainAdminsAreAdmins ? "true" : "false",
            "admin",
            UserRole.Admin);
        await settings.SetAsync(
            SettingRegistry.AdGroupRoleMapKey,
            mapJson ?? OpsMapJson(),
            "admin",
            UserRole.Admin);

        var ldap = scope.ServiceProvider.GetRequiredService<ILdapClient>() as FakeLdapClient;
        if (ldap is not null)
        {
            ldap.BaseDn = "DC=example,DC=local";
            ldap.DomainFqdn = domain;
            ldap.DomainSid = DomainSid;
            ldap.NetBiosName = "EXAMPLE";
            if (ldap.Groups.All(g => g.Sid != OpsGroupSid))
            {
                ldap.Groups.Add(OpsGroup());
            }
        }
    }
}
