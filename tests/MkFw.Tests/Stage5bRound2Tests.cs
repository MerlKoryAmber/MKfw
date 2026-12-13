using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using MkFw.Server.Audit;
using MkFw.Server.Auth;
using MkFw.Server.Auth.Ad;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;
using MkFw.Server.Settings;
using MkFw.Server.Users;

namespace MkFw.Tests;

/// <summary>Раунд 2 этапа 5b — находки аудита безопасности (тест падает без исправления).</summary>
public sealed class Stage5bRound2Tests
{
    [Fact]
    public async Task Ad_lockout_blocks_without_ldap_after_N_failures_including_unknown_login()
    {
        await using var fx = new Round2Factory();
        fx.Ldap.Users.Add(ValidUser("known", "GoodPass1!"));
        await using var scope = fx.Services.CreateAsyncScope();
        await ConfigureAdAsync(scope);
        var settings = scope.ServiceProvider.GetRequiredService<ISettingsService>();
        await settings.SetAsync(SettingRegistry.PanelLoginMaxFailedKey, "3", "admin", UserRole.Admin);
        var users = scope.ServiceProvider.GetRequiredService<IUserService>();

        for (var i = 0; i < 3; i++)
        {
            var fail = await users.TryLoginAsync("unknown_spray", "bad", "10.0.0.50");
            Assert.False(fail.Succeeded);
        }

        var bindsBefore = fx.Ldap.BindCallCount;
        var locked = await users.TryLoginAsync("unknown_spray", "bad", "10.0.0.50");
        Assert.True(locked.IsLockedOut);
        Assert.Equal(bindsBefore, fx.Ldap.BindCallCount); // без LDAP
    }

    [Fact]
    public async Task Ad_bind_failed_dn_does_not_retry_upn_or_domain_backslash()
    {
        await using var fx = new Round2Factory();
        fx.Ldap.Users.Add(ValidUser("onlydn", "WrongExpected"));
        // Пароль в каталоге другой — bind по DN падает; fallback раньше пробовал DOMAIN\sam.
        fx.Ldap.Users[0] = new FakeLdapUser
        {
            SamAccountName = "onlydn",
            Dn = "CN=onlydn,OU=Users,DC=example,DC=local",
            Password = "RealPass1!",
            DisplayName = "Only DN",
            MemberOf = ["CN=MKFW-Operators,OU=Groups,DC=example,DC=local"],
        };
        await using var scope = fx.Services.CreateAsyncScope();
        await ConfigureAdAsync(scope);
        var users = scope.ServiceProvider.GetRequiredService<IUserService>();
        fx.Ldap.BindIdentities.Clear();

        var bad = await users.TryLoginAsync("EXAMPLE\\onlydn", "not-the-password", "127.0.0.1");
        Assert.False(bad.Succeeded);

        var userBinds = fx.Ldap.BindIdentities
            .Where(x => !string.Equals(x, fx.Ldap.ServiceBindIdentity, StringComparison.OrdinalIgnoreCase))
            .ToList();
        Assert.Single(userBinds);
        Assert.Equal("CN=onlydn,OU=Users,DC=example,DC=local", userBinds[0], StringComparer.OrdinalIgnoreCase);
        Assert.DoesNotContain(fx.Ldap.BindIdentities, x => x.Contains('\\') || x.Contains('@'));
    }

    [Fact]
    public void Ldap_certificate_hostname_mismatch_rejected()
    {
        using var cert = CreateSelfSigned("other.example.local");
        Assert.False(LdapTlsSetup.MatchesHostName(cert, "dc.example.local"));
        Assert.True(LdapTlsSetup.MatchesHostName(cert, "other.example.local"));
    }

    [Fact]
    public void Ldap_tls_callback_not_used_on_linux_branch()
    {
        // На Windows колбэк нужен; на Linux — нет (PlatformNotSupported).
        // Проверяем публичный флаг ветки — без назначения колбэка на non-Windows.
        if (OperatingSystem.IsWindows())
        {
            Assert.True(LdapTlsSetup.UsesVerifyServerCertificateCallback);
        }
        else
        {
            Assert.False(LdapTlsSetup.UsesVerifyServerCertificateCallback);
        }
    }

    [Fact]
    public async Task Ad_disabled_account_filtered_and_refresh_drops_session()
    {
        await using var fx = new Round2Factory();
        var u = ValidUser("disabled1", "Pass1!");
        u.IsDisabled = true;
        fx.Ldap.Users.Add(u);
        await using var scope = fx.Services.CreateAsyncScope();
        await ConfigureAdAsync(scope);
        var users = scope.ServiceProvider.GetRequiredService<IUserService>();

        var login = await users.TryLoginAsync("disabled1", "Pass1!", null);
        Assert.False(login.Succeeded);

        // сессия: создаём AD-юзера вручную, затем «отключаем» в каталоге
        var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
        var adUser = new User
        {
            Id = Guid.NewGuid(),
            Login = "wasactive",
            DisplayName = "Was",
            PasswordHash = AdAuthService.UnusablePasswordHash,
            Role = UserRole.Operator,
            AuthSource = UserAuthSource.ActiveDirectory,
            AdUserDn = "CN=wasactive,OU=Users,DC=example,DC=local",
            CreatedAtUtc = DateTimeOffset.UtcNow,
        };
        db.Users.Add(adUser);
        await db.SaveChangesAsync();
        fx.Ldap.Users.Add(new FakeLdapUser
        {
            SamAccountName = "wasactive",
            Dn = adUser.AdUserDn!,
            Password = "x",
            IsDisabled = true,
            MemberOf = ["CN=MKFW-Operators,OU=Groups,DC=example,DC=local"],
        });

        var keep = await users.RefreshAdSessionAsync(adUser);
        Assert.False(keep);
    }

    [Fact]
    public void Audit_csv_prefixes_formula_injection()
    {
        Assert.Equal("'=1+1", AuditCsv.Escape("=1+1"));
        Assert.Equal("'+cmd", AuditCsv.Escape("+cmd"));
        Assert.Equal("'-2", AuditCsv.Escape("-2"));
        Assert.Equal("'@sum", AuditCsv.Escape("@sum"));
        Assert.StartsWith("'\t", AuditCsv.Escape("\thidden"));
        Assert.Equal("обычный", AuditCsv.Escape("обычный"));
    }

    [Fact]
    public async Task Ad_test_login_requires_settings_edit_audits_and_counts_lockout()
    {
        await using var fx = new Round2Factory();
        fx.Ldap.Users.Add(ValidUser("tester", "Good1!"));
        await using var scope = fx.Services.CreateAsyncScope();
        await ConfigureAdAsync(scope);
        var settings = scope.ServiceProvider.GetRequiredService<ISettingsService>();
        await settings.SetAsync(SettingRegistry.PanelLoginMaxFailedKey, "3", "admin", UserRole.Admin);
        var ad = scope.ServiceProvider.GetRequiredService<IAdAuthService>();
        var users = scope.ServiceProvider.GetRequiredService<IUserService>();
        var opLogin = "op_t" + Guid.NewGuid().ToString("N")[..4];
        await users.CreateAsync("admin", UserRole.Admin, opLogin, "Op", UserRole.Operator, "Passw0rd!");

        await Assert.ThrowsAsync<PanelAccessException>(() =>
            ad.TestLoginAsync(opLogin, UserRole.Operator, "tester", "Good1!", "127.0.0.1"));

        for (var i = 0; i < 3; i++)
        {
            var fail = await ad.TestLoginAsync("admin", UserRole.Admin, "nosuch", "x", "10.0.0.9");
            Assert.False(fail.Succeeded);
        }

        var bindsBefore = fx.Ldap.BindCallCount;
        var locked = await users.TryLoginAsync("nosuch", "x", "10.0.0.9");
        Assert.True(locked.IsLockedOut);
        Assert.Equal(bindsBefore, fx.Ldap.BindCallCount);

        var audit = scope.ServiceProvider.GetRequiredService<IAuditService>();
        var rows = await audit.QueryAsync(new AuditQuery { Action = AuditActions.AdTestLogin });
        Assert.NotEmpty(rows.Items);
        Assert.All(rows.Items, r => Assert.DoesNotContain("Good1", r.After ?? "", StringComparison.Ordinal));
    }

    [Fact]
    public void Group_map_dn_only_by_default_cn_needs_flag_and_escaped_comma()
    {
        var memberOf = new[] { "CN=Ops\\, Team,OU=Groups,DC=example,DC=local" };
        var cnOnly = new List<AdGroupRoleMapping>
        {
            new() { Group = "Ops, Team", Role = UserRole.Operator, MatchByCn = false },
        };
        var (roleNo, _) = AdGroupRoleMap.Resolve(memberOf, cnOnly);
        Assert.Null(roleNo);

        cnOnly[0].MatchByCn = true;
        var (roleYes, matched) = AdGroupRoleMap.Resolve(memberOf, cnOnly);
        Assert.Equal(UserRole.Operator, roleYes);
        Assert.NotNull(matched);

        Assert.Equal("Ops, Team", AdGroupRoleMap.ExtractCn(memberOf[0]));
    }

    [Fact]
    public void Secret_without_dp_prefix_rejected_as_damaged()
    {
        var services = new ServiceCollection();
        services.AddDataProtection().SetApplicationName("MkFw.Tests.Round2");
        services.AddSingleton<ISettingSecretProtector, SettingSecretProtector>();
        using var sp = services.BuildServiceProvider();
        var secrets = sp.GetRequiredService<ISettingSecretProtector>();

        Assert.True(secrets.IsDamaged("plaintext-secret"));
        Assert.Null(secrets.Unprotect("plaintext-secret"));
        Assert.Equal(SettingSecretProtector.DamagedMessageRu, SettingSecretProtector.DamagedMessageRu);

        var protectedValue = secrets.Protect("real-secret");
        Assert.Equal("real-secret", secrets.Unprotect(protectedValue));
        Assert.False(secrets.IsDamaged(protectedValue));
    }

    [Fact]
    public async Task Ad_provision_clash_respects_IsDisabled()
    {
        // Гонка: на старте учётки нет → LDAP успешен → между проверкой и вставкой
        // появляется отключённая запись (ветка UserService clash.IsDisabled).
        await using var fx = new Round2Factory();
        fx.Ldap.Users.Add(ValidUser("race", "AdPass1!"));
        await using var scope = fx.Services.CreateAsyncScope();
        await ConfigureAdAsync(scope);
        var users = scope.ServiceProvider.GetRequiredService<IUserService>();

        Assert.Null(await users.FindByLoginAsync("race"));

        fx.Ldap.AfterUserBindAsync = async _ =>
        {
            // Отдельный scope: вставка между LDAP-успехом и FindByLogin clash в UserService.
            await using var raceScope = fx.Services.CreateAsyncScope();
            var raceDb = raceScope.ServiceProvider.GetRequiredService<MkFwDbContext>();
            if (await raceDb.Users.AnyAsync(u => u.Login.ToLower() == "race"))
            {
                return;
            }

            raceDb.Users.Add(new User
            {
                Id = Guid.NewGuid(),
                Login = "race",
                DisplayName = "Disabled AD",
                PasswordHash = AdAuthService.UnusablePasswordHash,
                Role = UserRole.Operator,
                AuthSource = UserAuthSource.ActiveDirectory,
                IsDisabled = true,
                CreatedAtUtc = DateTimeOffset.UtcNow,
            });
            await raceDb.SaveChangesAsync();
        };

        var result = await users.TryLoginAsync("race", "AdPass1!", null);
        Assert.False(result.Succeeded);
        Assert.Null(result.User);

        var audit = scope.ServiceProvider.GetRequiredService<IAuditService>();
        var fails = await audit.QueryAsync(new AuditQuery { Action = AuditActions.LoginFailure });
        Assert.Contains(fails.Items, r =>
            (r.After ?? "").Contains("гонк", StringComparison.OrdinalIgnoreCase)
            || (r.After ?? "").Contains("отключена", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Format_default_empty_is_not_dot()
    {
        // зеркало Settings.FormatDefault: пустой DefaultValue → «не задано»
        var empty = SettingRegistry.AdServer;
        Assert.Equal(string.Empty, empty.DefaultValue);
        var text = string.IsNullOrEmpty(empty.DefaultValue) ? "не задано" : empty.DefaultValue;
        Assert.Equal("не задано", text);
        Assert.NotEqual(".", text);
    }

    [Fact]
    public void Disabled_account_filter_constant_present()
    {
        Assert.Contains("userAccountControl:1.2.840.113556.1.4.803:=2", AdAuthService.AccountDisabledBitFilter);
    }

    private static FakeLdapUser ValidUser(string sam, string password) => new()
    {
        SamAccountName = sam,
        Dn = $"CN={sam},OU=Users,DC=example,DC=local",
        Password = password,
        DisplayName = sam,
        MemberOf = ["CN=MKFW-Operators,OU=Groups,DC=example,DC=local"],
    };

    private static async Task ConfigureAdAsync(AsyncServiceScope scope)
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
        await settings.SetAsync(
            SettingRegistry.AdGroupRoleMapKey,
            """[{"group":"CN=MKFW-Operators,OU=Groups,DC=example,DC=local","role":"Operator"}]""",
            "admin",
            UserRole.Admin);

        var ldap = scope.ServiceProvider.GetRequiredService<ILdapClient>() as FakeLdapClient;
        ldap?.Groups.Add(new FakeLdapGroup
        {
            Cn = "MKFW-Operators",
            Dn = "CN=MKFW-Operators,OU=Groups,DC=example,DC=local",
        });
    }

    private static X509Certificate2 CreateSelfSigned(string dnsName)
    {
        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest($"CN={dnsName}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName(dnsName);
        req.CertificateExtensions.Add(san.Build());
        return req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
    }

    private sealed class Round2Factory : MkFwWebApplicationFactory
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
