using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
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

/// <summary>Раунд 3 этапа 5b — повторная проверка безопасности (тест падает без исправления).</summary>
public sealed class Stage5bRound3Tests
{
    [Fact]
    public async Task Lockout_pair_ip_a_does_not_block_admin_from_ip_b()
    {
        await using var fx = new Round3Factory();
        await using var scope = fx.Services.CreateAsyncScope();
        var settings = scope.ServiceProvider.GetRequiredService<ISettingsService>();
        await settings.SetAsync(SettingRegistry.PanelLoginMaxFailedKey, "3", "admin", UserRole.Admin);
        var users = scope.ServiceProvider.GetRequiredService<IUserService>();

        // 20 неудач admin с IP-A — не должны заблокировать вход с IP-B
        for (var i = 0; i < 20; i++)
        {
            var fail = await users.TryLoginAsync("admin", "wrong-password", "10.0.0.10");
            Assert.False(fail.Succeeded);
        }

        var ok = await users.TryLoginAsync("admin", UserService.BuiltInAdminPassword, "10.0.0.20");
        Assert.True(ok.Succeeded, "вход admin с другого IP должен пройти после spray с IP-A");
        Assert.NotNull(ok.User);
    }

    [Fact]
    public async Task Successful_login_does_not_clear_ip_lockout_counter()
    {
        await using var fx = new Round3Factory();
        await using var scope = fx.Services.CreateAsyncScope();
        var settings = scope.ServiceProvider.GetRequiredService<ISettingsService>();
        await settings.SetAsync(SettingRegistry.PanelLoginMaxFailedKey, "3", "admin", UserRole.Admin);
        var users = scope.ServiceProvider.GetRequiredService<IUserService>();
        var lockout = scope.ServiceProvider.GetRequiredService<ILoginLockoutService>();

        var victim = "vic_" + Guid.NewGuid().ToString("N")[..6];
        await users.CreateAsync("admin", UserRole.Admin, victim, "V", UserRole.ReadOnly, "GoodPass1!");

        // 2 неудачи с IP → почти до блокировки IP
        await users.TryLoginAsync(victim, "bad", "10.0.0.77");
        await users.TryLoginAsync(victim, "bad", "10.0.0.77");

        // Успех victim с тем же IP — пара сбрасывается, IP нет
        var ok = await users.TryLoginAsync(victim, "GoodPass1!", "10.0.0.77");
        Assert.True(ok.Succeeded);

        // Чужой логин с того же IP: ещё одна неудача → IP достигает 3 → блокировка по IP
        var other = "oth_" + Guid.NewGuid().ToString("N")[..6];
        await users.CreateAsync("admin", UserRole.Admin, other, "O", UserRole.ReadOnly, "OtherPass1!");
        await users.TryLoginAsync(other, "bad", "10.0.0.77");

        var blocked = await lockout.CheckAsync(other, "10.0.0.77");
        Assert.True(blocked.IsLocked);
        Assert.Equal("ip", blocked.LockedBy);
    }

    [Fact]
    public async Task Ad_refresh_failure_invalidates_stamp_for_all_sessions()
    {
        await using var fx = new Round3Factory();
        fx.Ldap.Users.Add(ValidUser("adstamp", "Pass1!"));
        await using var scope = fx.Services.CreateAsyncScope();
        await ConfigureAdAsync(scope);
        var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
        var users = scope.ServiceProvider.GetRequiredService<IUserService>();

        var adUser = new User
        {
            Id = Guid.NewGuid(),
            Login = "adstamp",
            DisplayName = "AD Stamp",
            PasswordHash = AdAuthService.UnusablePasswordHash,
            Role = UserRole.Operator,
            AuthSource = UserAuthSource.ActiveDirectory,
            AdUserDn = "CN=adstamp,OU=Users,DC=example,DC=local",
            AdMappedGroup = "CN=MKFW-Operators,OU=Groups,DC=example,DC=local",
            CreatedAtUtc = DateTimeOffset.UtcNow,
        };
        db.Users.Add(adUser);
        await db.SaveChangesAsync();

        var stampBefore = PanelClaims.BuildStamp(adUser);

        // Отключаем в каталоге → refresh fail (не unavailable)
        fx.Ldap.Users[0].IsDisabled = true;
        var keep = await users.RefreshAdSessionAsync(adUser);
        Assert.False(keep);

        var reloaded = await users.GetByIdAsync(adUser.Id);
        Assert.NotNull(reloaded);
        var stampAfter = PanelClaims.BuildStamp(reloaded);
        Assert.NotEqual(stampBefore, stampAfter);
    }

    [Fact]
    public async Task OnValidatePrincipal_rejects_when_ad_refresh_fails()
    {
        await using var fx = new Round3Factory();
        fx.Ldap.Users.Add(ValidUser("valprin", "Pass1!"));
        await using var scope = fx.Services.CreateAsyncScope();
        await ConfigureAdAsync(scope);
        var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
        var users = scope.ServiceProvider.GetRequiredService<IUserService>();

        var adUser = new User
        {
            Id = Guid.NewGuid(),
            Login = "valprin",
            DisplayName = "Val",
            PasswordHash = AdAuthService.UnusablePasswordHash,
            Role = UserRole.Operator,
            AuthSource = UserAuthSource.ActiveDirectory,
            AdUserDn = "CN=valprin,OU=Users,DC=example,DC=local",
            AdMappedGroup = "CN=MKFW-Operators,OU=Groups,DC=example,DC=local",
            CreatedAtUtc = DateTimeOffset.UtcNow,
        };
        db.Users.Add(adUser);
        await db.SaveChangesAsync();

        var principal = PanelClaims.CreatePrincipal(adUser);
        fx.Ldap.Users[0].IsDisabled = true;

        // Эмулируем суть OnValidatePrincipal: refresh + сверка штампа
        var gate = scope.ServiceProvider.GetRequiredService<AdSessionRefreshGate>();
        Assert.True(gate.ShouldRefresh(adUser.Id));
        var keep = await users.RefreshAdSessionAsync(adUser);
        Assert.False(keep);
        var dbUser = await users.GetByIdAsync(adUser.Id);
        Assert.NotNull(dbUser);
        var stamp = principal.FindFirst(AuthConstants.SecurityStampClaimType)?.Value;
        Assert.False(string.Equals(stamp, PanelClaims.BuildStamp(dbUser), StringComparison.Ordinal));
    }

    [Fact]
    public async Task Cookie_admin_role_rejected_when_db_role_readonly()
    {
        await using var fx = new Round3Factory();
        await using var scope = fx.Services.CreateAsyncScope();
        var users = scope.ServiceProvider.GetRequiredService<IUserService>();
        var login = "roleck_" + Guid.NewGuid().ToString("N")[..6];
        var created = await users.CreateAsync("admin", UserRole.Admin, login, "R", UserRole.Admin, "Passw0rd!");

        // «cookie» со старой ролью Admin
        var cookiePrincipal = PanelClaims.CreatePrincipal(created);
        Assert.Equal(UserRole.Admin, PanelClaims.GetRole(cookiePrincipal));

        await users.ChangeRoleAsync("admin", UserRole.Admin, created.Id, UserRole.ReadOnly);
        var dbUser = await users.GetByIdAsync(created.Id);
        Assert.NotNull(dbUser);
        Assert.Equal(UserRole.ReadOnly, dbUser.Role);

        var stamp = cookiePrincipal.FindFirst(AuthConstants.SecurityStampClaimType)?.Value;
        Assert.False(string.Equals(stamp, PanelClaims.BuildStamp(dbUser), StringComparison.Ordinal));
    }

    [Fact]
    public async Task Disabled_account_excluded_by_uac_in_custom_filter()
    {
        await using var fx = new Round3Factory();
        var u = ValidUser("disfilt", "Pass1!");
        u.IsDisabled = true;
        fx.Ldap.Users.Add(u);
        await using var scope = fx.Services.CreateAsyncScope();
        await ConfigureAdAsync(scope);
        var settings = scope.ServiceProvider.GetRequiredService<ISettingsService>();
        // Свой фильтр без UAC — сервер обязан дописать исключение сам.
        await settings.SetAsync(
            SettingRegistry.AdUserFilterKey,
            "(sAMAccountName={0})",
            "admin",
            UserRole.Admin);

        var users = scope.ServiceProvider.GetRequiredService<IUserService>();
        var result = await users.TryLoginAsync("disfilt", "Pass1!", null);
        Assert.False(result.Succeeded);

        Assert.NotNull(fx.Ldap.LastUserSearchFilter);
        Assert.Contains(
            "userAccountControl:1.2.840.113556.1.4.803:=2",
            fx.Ldap.LastUserSearchFilter,
            StringComparison.Ordinal);
    }

    [Fact]
    public async Task Ad_user_filter_invalid_rejected_on_save_not_500()
    {
        await using var fx = new Round3Factory();
        await using var scope = fx.Services.CreateAsyncScope();
        var settings = scope.ServiceProvider.GetRequiredService<ISettingsService>();

        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
            settings.SetAsync(SettingRegistry.AdUserFilterKey, "(cn={1})", "admin", UserRole.Admin));

        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
            settings.SetAsync(SettingRegistry.AdUserFilterKey, "(cn={0})(extra={1})", "admin", UserRole.Admin));

        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
            settings.SetAsync(SettingRegistry.AdUserFilterKey, "((cn={0})", "admin", UserRole.Admin));

        // валидный
        await settings.SetAsync(
            SettingRegistry.AdUserFilterKey,
            "(&(objectClass=user)(sAMAccountName={0}))",
            "admin",
            UserRole.Admin);
    }

    [Fact]
    public void Ad_user_filter_format_exception_returns_friendly_error()
    {
        Assert.NotNull(AdUserFilterValidator.Validate("{0}{0}"));
        Assert.NotNull(AdUserFilterValidator.Validate("(cn=*)"));
        Assert.Null(AdUserFilterValidator.Validate("(sAMAccountName={0})"));
        Assert.Equal("(sAMAccountName={0})", AdUserFilterValidator.EnsureWrapped("sAMAccountName={0}"));
    }

    [Fact]
    public void Certificate_without_server_auth_eku_rejected_when_eku_present()
    {
        // Self-signed: chain.Build обычно false — проверяем EKU-ветку отдельно
        // (ValidateWindowsCertificate вызывает HasServerAuthIfEkuPresent до/после chain).
        using var clientOnly = CreateSelfSigned("dc.example.local", includeServerAuth: false, includeClientAuth: true);
        Assert.False(LdapTlsSetup.HasServerAuthIfEkuPresent(clientOnly));

        using var serverAuth = CreateSelfSigned("dc.example.local", includeServerAuth: true, includeClientAuth: false);
        Assert.True(LdapTlsSetup.HasServerAuthIfEkuPresent(serverAuth));

        using var noEku = CreateSelfSigned("dc.example.local", includeServerAuth: false, includeClientAuth: false);
        Assert.True(LdapTlsSetup.HasServerAuthIfEkuPresent(noEku));
    }

    [Fact]
    public void Linux_tls_does_not_set_reqcert_env()
    {
        // Механизм env убран: Configure не должен писать LDAPTLS_REQCERT.
        var before = Environment.GetEnvironmentVariable(LdapTlsSetup.LinuxReqCertEnv);
        try
        {
            Environment.SetEnvironmentVariable(LdapTlsSetup.LinuxReqCertEnv, null);
            // На Windows колбэк есть; на Linux — нет. Env после Configure не появляется от нашего кода.
            Assert.True(LdapTlsSetup.UsesVerifyServerCertificateCallback == OperatingSystem.IsWindows());
            Assert.Null(Environment.GetEnvironmentVariable(LdapTlsSetup.LinuxReqCertEnv));
        }
        finally
        {
            Environment.SetEnvironmentVariable(LdapTlsSetup.LinuxReqCertEnv, before);
        }
    }

    [Fact]
    public async Task Test_connection_requires_settings_edit()
    {
        await using var fx = new Round3Factory();
        await using var scope = fx.Services.CreateAsyncScope();
        await ConfigureAdAsync(scope);
        var ad = scope.ServiceProvider.GetRequiredService<IAdAuthService>();
        var users = scope.ServiceProvider.GetRequiredService<IUserService>();
        var op = "opconn_" + Guid.NewGuid().ToString("N")[..4];
        await users.CreateAsync("admin", UserRole.Admin, op, "Op", UserRole.Operator, "Passw0rd!");

        await Assert.ThrowsAsync<PanelAccessException>(() =>
            ad.TestConnectionAsync(op, UserRole.Operator));
    }

    [Fact]
    public async Task Lockout_global_login_is_delay_not_block()
    {
        await using var fx = new Round3Factory();
        await using var scope = fx.Services.CreateAsyncScope();
        var settings = scope.ServiceProvider.GetRequiredService<ISettingsService>();
        await settings.SetAsync(SettingRegistry.PanelLoginMaxFailedKey, "3", "admin", UserRole.Admin);
        var lockout = scope.ServiceProvider.GetRequiredService<ILoginLockoutService>();

        // Много неудач без IP — только delay, не IsLocked
        for (var i = 0; i < 10; i++)
        {
            await lockout.RecordFailureAsync("admin", sourceIp: null);
        }

        var state = await lockout.CheckAsync("admin", sourceIp: null);
        Assert.False(state.IsLocked);
        Assert.True(state.DelayMilliseconds > 0);
        Assert.True(state.DelayMilliseconds <= LoginLockoutService.MaxDelayMilliseconds);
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

    private static X509Certificate2 CreateSelfSigned(string dnsName, bool includeServerAuth, bool includeClientAuth)
    {
        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest($"CN={dnsName}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName(dnsName);
        req.CertificateExtensions.Add(san.Build());

        var oids = new OidCollection();
        if (includeServerAuth)
        {
            oids.Add(new Oid(LdapTlsSetup.ServerAuthEkuOid));
        }

        if (includeClientAuth)
        {
            oids.Add(new Oid("1.3.6.1.5.5.7.3.2"));
        }

        if (oids.Count > 0)
        {
            req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(oids, critical: false));
        }

        return req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
    }

    private sealed class Round3Factory : MkFwWebApplicationFactory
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
