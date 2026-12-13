using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using MkFw.Contracts.Agent;
using MkFw.Server.Agents;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;
using MkFw.Server.Settings;
using MkFw.Server.Users;

namespace MkFw.Tests;

/// <summary>Исправления по аудиту безопасности этапа 1b (H1, H3, H4, M1, M7, M9) и признак клона ВМ.</summary>
public sealed class AgentSecurityFixesTests : IClassFixture<MkFwWebApplicationFactory>
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
    };

    private readonly MkFwWebApplicationFactory _factory;

    public AgentSecurityFixesTests(MkFwWebApplicationFactory factory) => _factory = factory;

    [Fact]
    public async Task H1_неудачная_регистрация_ничего_не_меняет_у_хоста_и_не_тратит_токен()
    {
        var mid = "h1-" + Guid.NewGuid().ToString("N");
        var (_, raw1) = await CreateTokenAsync("h1a");
        var (enroll, _, key) = await EnrollAsync(raw1, mid, "victim");
        key.Dispose();
        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            await scope.ServiceProvider.GetRequiredService<HostAdminService>()
                .RevokeAsync(enroll.HostId, "admin", UserRole.Admin);
        }

        var (token2, raw2) = await CreateTokenAsync("h1b");
        var resp = await AuthTestHelper.CreateClient(_factory).PostAsJsonAsync("/api/agent/enroll",
            Request(raw2, mid, "attacker", "-----BEGIN CERTIFICATE REQUEST-----\nmusor\n-----END CERTIFICATE REQUEST-----"),
            JsonOptions);
        Assert.False(resp.IsSuccessStatusCode);

        await using var s = _factory.Services.CreateAsyncScope();
        var db = s.ServiceProvider.GetRequiredService<MkFwDbContext>();
        var host = db.Hosts.Single(h => h.Id == enroll.HostId);
        Assert.True(host.IsRevoked);
        Assert.Equal("victim", host.Hostname);
        Assert.Equal(0, db.EnrollTokens.Single(t => t.Id == token2.Id).UsedCount);
    }

    [Fact]
    public async Task M7_продление_раньше_окна_отклоняется()
    {
        var (_, raw) = await CreateTokenAsync("m7");
        var (_, certPem, key) = await EnrollAsync(raw, "m7-" + Guid.NewGuid().ToString("N"), "m7-host");
        using var cert = X509Certificate2.CreateFromPem(certPem).CopyWithPrivateKey(key);
        using var newKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var req = new HttpRequestMessage(HttpMethod.Post, "/api/agent/renew");
        req.Headers.Add(AgentMtlsMiddleware.TestClientCertHeader, Convert.ToBase64String(cert.Export(X509ContentType.Cert)));
        req.Content = JsonContent.Create(new RenewRequest
        {
            CsrPem = new CertificateRequest("CN=tmp", newKey, HashAlgorithmName.SHA256).CreateSigningRequestPem(),
        }, options: JsonOptions);
        var resp = await AuthTestHelper.CreateClient(_factory).SendAsync(req);
        Assert.Equal(HttpStatusCode.Conflict, resp.StatusCode);
        key.Dispose();
    }

    [Fact]
    public async Task M9_слишком_длинное_имя_хоста_отклоняется()
    {
        var (token, raw) = await CreateTokenAsync("m9");
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var resp = await AuthTestHelper.CreateClient(_factory).PostAsJsonAsync("/api/agent/enroll",
            Request(raw, "m9-" + Guid.NewGuid().ToString("N"), new string('a', 300),
                new CertificateRequest("CN=tmp", key, HashAlgorithmName.SHA256).CreateSigningRequestPem()),
            JsonOptions);
        Assert.Equal(HttpStatusCode.BadRequest, resp.StatusCode);
        await using var s = _factory.Services.CreateAsyncScope();
        Assert.Equal(0, s.ServiceProvider.GetRequiredService<MkFwDbContext>().EnrollTokens.Single(t => t.Id == token.Id).UsedCount);
    }

    [Theory]
    [InlineData("$(id)")]
    [InlineData("host`whoami`:8444")]
    [InlineData("a b:8444")]
    [InlineData("x\";rm -rf /;\"")]
    public void M1_адрес_с_спецсимволами_не_попадает_в_команду(string address)
    {
        Assert.Throws<ArgumentException>(() => InstallCommandBuilder.BuildLinuxConfigure(address, new string('a', 64), "tok_EN-1"));
        Assert.Throws<ArgumentException>(() => InstallCommandBuilder.BuildWindowsMsiexec(address, new string('a', 64), "tok_EN-1"));
        Assert.False(AgentInstallScripts.IsValidAddress(address));
    }

    [Theory]
    [InlineData("mkfw.example.lan:8444")]
    [InlineData("10.1.2.3:8444")]
    [InlineData("[fd00::1]:8444")]
    [InlineData("mkfw")]
    public void M1_нормальные_адреса_принимаются(string address) => Assert.True(AgentInstallScripts.IsValidAddress(address));

    [Fact]
    public async Task M1_настройка_адреса_проверяется()
    {
        await using var s = _factory.Services.CreateAsyncScope();
        var settings = s.ServiceProvider.GetRequiredService<ISettingsService>();
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
            settings.SetAsync(SettingRegistry.AgentPublicAddressKey, "$(reboot)", "admin", UserRole.Admin));
    }

    [Fact]
    public void H3_токен_в_Linux_configure_через_stdin()
    {
        var cmd = InstallCommandBuilder.BuildLinuxConfigure("mkfw.lan:8444", new string('a', 64), "secretTOKEN_1");
        Assert.Contains("--token-file -", cmd);
        Assert.Contains("printf '%s' 'secretTOKEN_1'", cmd);
        var sudoPart = cmd[cmd.IndexOf("sudo", StringComparison.Ordinal)..];
        Assert.DoesNotContain("secretTOKEN_1", sudoPart);
    }

    [Fact]
    public void Windows_msiexec_содержит_адрес_отпечаток_токен_и_имя_msi()
    {
        var fp = new string('a', 64);
        var cmd = InstallCommandBuilder.BuildWindowsMsiexec("mkfw.lan:8444", fp, "tok_1");
        Assert.Contains("msiexec /i ", cmd);
        Assert.Contains(AgentInstallScripts.MsiFileName(), cmd);
        Assert.Contains("SERVER=mkfw.lan:8444", cmd);
        Assert.Contains($"CA_FINGERPRINT={fp}", cmd);
        Assert.Contains("TOKEN=tok_1", cmd);
        Assert.Contains("/qn", cmd);
    }

    [Fact]
    public async Task H4_анонимные_запросы_не_занимают_слоты_агентов()
    {
        var agentGate = _factory.Services.GetRequiredService<AgentConcurrencyGate>();
        var anonGate = _factory.Services.GetRequiredService<AgentAnonymousGate>();
        Assert.NotSame(agentGate, anonGate);

        var limit = AgentAnonymousGate.LimitFor(SettingRegistry.AgentMaxConcurrentRequestsDefault);
        for (var i = 0; i < limit; i++)
        {
            Assert.True(anonGate.TryEnter(limit));
        }

        try
        {
            var resp = await AuthTestHelper.CreateClient(_factory).GetAsync("/api/agent/ca");
            Assert.Equal(HttpStatusCode.ServiceUnavailable, resp.StatusCode);
            Assert.Equal(0, agentGate.Current); // слоты агентов не тронуты
        }
        finally
        {
            for (var i = 0; i < limit; i++)
            {
                anonGate.Exit();
            }
        }
    }

    [Fact]
    public async Task Клон_ВМ_переустановка_без_флага_старый_сертификат_ставит_флаг()
    {
        var mid = "clone-" + Guid.NewGuid().ToString("N");
        var (_, raw1) = await CreateTokenAsync("cl1");
        var (first, cert1Pem, key1) = await EnrollAsync(raw1, mid, "orig");
        var (_, raw2) = await CreateTokenAsync("cl2");
        var (_, _, key2) = await EnrollAsync(raw2, mid, "orig"); // переустановка на том же хосте
        key2.Dispose();

        await using (var s = _factory.Services.CreateAsyncScope())
        {
            Assert.False(s.ServiceProvider.GetRequiredService<MkFwDbContext>().Hosts.Single(h => h.Id == first.HostId).DuplicateSuspected);
        }

        // вторая копия ВМ продолжает ходить со старым сертификатом
        using var oldCert = X509Certificate2.CreateFromPem(cert1Pem).CopyWithPrivateKey(key1);
        using var req = new HttpRequestMessage(HttpMethod.Post, "/api/agent/poll");
        req.Headers.Add(AgentMtlsMiddleware.TestClientCertHeader, Convert.ToBase64String(oldCert.Export(X509ContentType.Cert)));
        req.Content = JsonContent.Create(new PollRequest { AgentVersion = "0.3.0", Hostname = "orig", OsVersion = "1", IpAddresses = [] }, options: JsonOptions);
        var resp = await AuthTestHelper.CreateClient(_factory).SendAsync(req);
        Assert.Equal(HttpStatusCode.Forbidden, resp.StatusCode);
        key1.Dispose();

        await using var s2 = _factory.Services.CreateAsyncScope();
        Assert.True(s2.ServiceProvider.GetRequiredService<MkFwDbContext>().Hosts.Single(h => h.Id == first.HostId).DuplicateSuspected);
    }

    private static EnrollRequest Request(string token, string mid, string hostname, string csr) => new()
    {
        Token = token,
        MachineId = mid,
        Hostname = hostname,
        OsFamily = "Linux",
        OsName = "Linux",
        OsVersion = "6.1",
        AgentVersion = "0.2.0",
        IpAddresses = ["10.0.0.5"],
        CsrPem = csr,
    };

    private async Task<(EnrollToken Entity, string Raw)> CreateTokenAsync(string name)
    {
        await using var scope = _factory.Services.CreateAsyncScope();
        return await scope.ServiceProvider.GetRequiredService<EnrollTokenService>()
            .CreateAsync("admin", UserRole.Admin, name + "-" + Guid.NewGuid().ToString("N")[..6], null, null);
    }

    private async Task<(EnrollResponse Enroll, string CertPem, ECDsa Key)> EnrollAsync(string raw, string mid, string hostname)
    {
        var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var csr = new CertificateRequest("CN=tmp", key, HashAlgorithmName.SHA256).CreateSigningRequestPem();
        var resp = await AuthTestHelper.CreateClient(_factory).PostAsJsonAsync("/api/agent/enroll", Request(raw, mid, hostname, csr), JsonOptions);
        var body = await resp.Content.ReadAsStringAsync();
        Assert.True(resp.IsSuccessStatusCode, body);
        var enroll = JsonSerializer.Deserialize<EnrollResponse>(body, JsonOptions)!;
        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            await scope.ServiceProvider.GetRequiredService<HostApprovalService>()
                .ApproveAsync([enroll.HostId], "admin", UserRole.Admin);
        }

        return (enroll, enroll.CertificatePem, key);
    }
}
