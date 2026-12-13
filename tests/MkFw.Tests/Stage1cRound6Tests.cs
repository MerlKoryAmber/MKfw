using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using MkFw.Contracts.Agent;
using MkFw.MsiPatch;
using MkFw.Server.Agents;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;
using MkFw.Server.Users;

namespace MkFw.Tests;

public sealed class Stage1cRound6Tests : IClassFixture<MkFwWebApplicationFactory>
{
    private static readonly JsonSerializerOptions JsonOptions = new() { PropertyNameCaseInsensitive = true };

    private readonly MkFwWebApplicationFactory _factory;

    public Stage1cRound6Tests(MkFwWebApplicationFactory factory) => _factory = factory;

    [Fact]
    public async Task Renew_потерянный_ответ_poll_старым_200_повторный_renew_poll_новым_отзывает_старые()
    {
        var raw = await CreateTokenRawAsync();
        var (_, cert, hostId) = await EnrollAsync(raw, "r6-lost-" + Guid.NewGuid().ToString("N"), "wait-r6");
        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
            var row = await db.AgentCertificates.FirstAsync(c => c.HostId == hostId);
            row.NotAfterUtc = DateTimeOffset.UtcNow.AddHours(1);
            await db.SaveChangesAsync();
        }

        var client = AuthTestHelper.CreateClient(_factory);
        using var ecdsa1 = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var csr1 = new CertificateRequest("CN=tmp", ecdsa1, HashAlgorithmName.SHA256).CreateSigningRequestPem();
        var renew1 = await client.SendAsync(Mtls(cert, HttpMethod.Post, "/api/agent/renew", new RenewRequest { CsrPem = csr1 }));
        Assert.True(renew1.IsSuccessStatusCode, await renew1.Content.ReadAsStringAsync());
        var body1 = JsonSerializer.Deserialize<RenewResponse>(await renew1.Content.ReadAsStringAsync(), JsonOptions)!;
        using var pem1 = X509Certificate2.CreateFromPem(body1.CertificatePem);
        using var with1 = pem1.CopyWithPrivateKey(ecdsa1);
        var unusedNew = LoadPfx(with1);

        var pollOld = await client.SendAsync(Mtls(cert, HttpMethod.Post, "/api/agent/poll", Poll("wait-r6")));
        Assert.Equal(HttpStatusCode.OK, pollOld.StatusCode);

        using var ecdsa2 = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var csr2 = new CertificateRequest("CN=tmp", ecdsa2, HashAlgorithmName.SHA256).CreateSigningRequestPem();
        var renew2 = await client.SendAsync(Mtls(cert, HttpMethod.Post, "/api/agent/renew", new RenewRequest { CsrPem = csr2 }));
        Assert.Equal(HttpStatusCode.OK, renew2.StatusCode);
        var body2 = JsonSerializer.Deserialize<RenewResponse>(await renew2.Content.ReadAsStringAsync(), JsonOptions)!;
        using var pem2 = X509Certificate2.CreateFromPem(body2.CertificatePem);
        using var with2 = pem2.CopyWithPrivateKey(ecdsa2);
        var latest = LoadPfx(with2);
        var latestThumb = Convert.ToHexString(latest.GetCertHash(HashAlgorithmName.SHA256));

        var pollNew = await client.SendAsync(Mtls(latest, HttpMethod.Post, "/api/agent/poll", Poll("wait-r6")));
        Assert.Equal(HttpStatusCode.OK, pollNew.StatusCode);

        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
            var host = await db.Hosts.Include(h => h.Certificates).FirstAsync(h => h.Id == hostId);
            var live = host.Certificates.Where(c => c.RevokedAtUtc is null).ToList();
            Assert.Single(live);
            Assert.Equal(latestThumb, live[0].Thumbprint, StringComparer.OrdinalIgnoreCase);
            Assert.All(host.Certificates.Where(c => !string.Equals(c.Thumbprint, latestThumb, StringComparison.OrdinalIgnoreCase)),
                c => Assert.NotNull(c.RevokedAtUtc));
        }
    }

    [Fact]
    public async Task Pending_renew_дважды_одна_строка_принять_по_старому_отпечатку_poll_последним_200()
    {
        var raw = await CreateTokenRawAsync();
        var (_, cert, hostId) = await EnrollAsync(raw, "r6-app-" + Guid.NewGuid().ToString("N"), "pend-r6");
        string firstThumb;
        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
            var row = await db.AgentCertificates.FirstAsync(c => c.HostId == hostId);
            firstThumb = row.Thumbprint;
            row.NotAfterUtc = DateTimeOffset.UtcNow.AddHours(1);
            await db.SaveChangesAsync();
        }

        var client = AuthTestHelper.CreateClient(_factory);
        X509Certificate2 latest = cert;
        for (var i = 0; i < 2; i++)
        {
            using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var csr = new CertificateRequest("CN=tmp", ecdsa, HashAlgorithmName.SHA256).CreateSigningRequestPem();
            var renew = await client.SendAsync(Mtls(cert, HttpMethod.Post, "/api/agent/renew", new RenewRequest { CsrPem = csr }));
            Assert.True(renew.IsSuccessStatusCode, await renew.Content.ReadAsStringAsync());
            var body = JsonSerializer.Deserialize<RenewResponse>(await renew.Content.ReadAsStringAsync(), JsonOptions)!;
            using var pem = X509Certificate2.CreateFromPem(body.CertificatePem);
            using var withKey = pem.CopyWithPrivateKey(ecdsa);
            latest = LoadPfx(withKey);
        }

        string latestThumb;
        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
            var host = await db.Hosts.Include(h => h.Certificates).FirstAsync(h => h.Id == hostId);
            var live = host.Certificates.Where(c => c.RevokedAtUtc is null).ToList();
            Assert.True(live.Count >= 2, $"ожидали ≥2 живых (исходный + последний renew), получили {live.Count}");
            Assert.True(live.Select(c => c.ApplicationId).Distinct().Count() == 1);
            var items = await scope.ServiceProvider.GetRequiredService<HostAdminService>().ListAsync();
            var row = items.First(h => h.Id == hostId);
            Assert.Single(row.PendingApplications ?? []);
            latestThumb = live.OrderByDescending(c => c.IssuedAtUtc).First().Thumbprint;
            await scope.ServiceProvider.GetRequiredService<HostApprovalService>()
                .ApproveByThumbprintsAsync([firstThumb], "admin", UserRole.Admin);
        }

        var poll = await client.SendAsync(Mtls(latest, HttpMethod.Post, "/api/agent/poll", Poll("pend-r6")));
        Assert.Equal(HttpStatusCode.OK, poll.StatusCode);
        var pr = JsonSerializer.Deserialize<PollResponse>(await poll.Content.ReadAsStringAsync(), JsonOptions)!;
        Assert.False(pr.AwaitingApproval);

        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
            var host = await db.Hosts.Include(h => h.Certificates).FirstAsync(h => h.Id == hostId);
            Assert.Equal(ApprovalState.Approved, host.ApprovalState);
            var live = host.Certificates.Where(c => c.RevokedAtUtc is null).ToList();
            Assert.Single(live);
            Assert.Equal(latestThumb, live[0].Thumbprint, StringComparer.OrdinalIgnoreCase);
        }
    }

    [Fact]
    public void TemplateProductCode_версии_разные_UpgradeCode_тот_же_токен_другой()
    {
        var tN = MsiInstallerCodes.TemplateProductCode("0.12.5");
        var tNext = MsiInstallerCodes.TemplateProductCode("0.12.6");
        var token = MsiInstallerCodes.ProductCode("token-a", "10.0.0.5:8444", "aa", "0.12.5");
        Assert.NotEqual(tN, tNext);
        Assert.Equal(tN, MsiInstallerCodes.TemplateProductCode("0.12.5"));
        Assert.Equal(MsiInstallerCodes.AgentUpgradeCode, Guid.Parse("A3B7C1D2-E4F5-6789-ABCD-0123456789EF"));
        Assert.NotEqual(tN, token);
        Assert.NotEqual(MsiInstallerCodes.ProductCodePlaceholder, MsiInstallerCodes.Format(tN), StringComparer.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Автоотклонение_system_не_трогает_принятую_между_выборкой_и_отклонением()
    {
        var raw = await CreateTokenRawAsync();
        var (_, _, hostId) = await EnrollAsync(raw, "r6-race-rej-" + Guid.NewGuid().ToString("N"), "keep-approved");
        await using var scope = _factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
        var cert = await db.AgentCertificates.FirstAsync(c => c.HostId == hostId);
        cert.RequestedAtUtc = DateTimeOffset.UtcNow.AddDays(-10);
        await db.SaveChangesAsync();
        var approval = scope.ServiceProvider.GetRequiredService<HostApprovalService>();
        await approval.ApproveByThumbprintsAsync([cert.Thumbprint], "admin", UserRole.Admin);
        var n = await approval.RejectExpiredApplicationsAsync(7, [hostId]);
        Assert.Equal(0, n);
        var host = await db.Hosts.AsNoTracking().FirstAsync(h => h.Id == hostId);
        Assert.Equal(ApprovalState.Approved, host.ApprovalState);
        Assert.False(host.IsRevoked);
    }

    [SkippableFact]
    public async Task Rpm_два_сбора_с_очисткой_кэша_одинаковый_sha()
    {
        var nfpm = FindNfpm();
        Skip.If(nfpm is null, "nFPM недоступен (tools/.cache/nfpm или BaseDirectory/tools)");
        var agentBin = FindLinuxAgentBin();
        Skip.If(agentBin is null, "нет linux-агента (dist/*/agent-linux-x64/mkfw-agent)");

        EnsureNfpmInBaseDirectory(nfpm);
        EnsureLinuxAgentInBaseDirectory(agentBin);

        var raw = await CreateTokenRawAsync();
        Guid tokenId;
        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
            var token = await db.EnrollTokens.FirstAsync(t => t.TokenHash == TokenHash.Sha256Hex(raw));
            tokenId = token.Id;
            var setting = await db.Settings.FindAsync(MkFw.Server.Settings.SettingRegistry.AgentPublicAddressKey);
            if (setting is null)
            {
                db.Settings.Add(new Setting
                {
                    Key = MkFw.Server.Settings.SettingRegistry.AgentPublicAddressKey,
                    Value = "10.0.0.5:8444",
                    UpdatedAtUtc = DateTimeOffset.UtcNow,
                    UpdatedBy = "test",
                });
            }
            else
            {
                setting.Value = "10.0.0.5:8444";
            }

            await db.SaveChangesAsync();
        }

        byte[] first;
        byte[] second;
        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var pkgs = scope.ServiceProvider.GetRequiredService<AgentEnrollPackageService>();
            var (bytes, _) = await pkgs.GetAsync(tokenId, EnrollPackageFormat.Rpm, 8444, "admin", UserRole.Admin, auditDownload: false);
            first = bytes;
            var dataDir = scope.ServiceProvider.GetRequiredService<Microsoft.Extensions.Options.IOptions<MkFw.Server.Configuration.MkFwOptions>>().Value.DataDir;
            var cacheDir = EnrollPackageCache.DirectoryPath(dataDir);
            if (Directory.Exists(cacheDir))
            {
                Directory.Delete(cacheDir, recursive: true);
            }

            var (bytes2, _) = await pkgs.GetAsync(tokenId, EnrollPackageFormat.Rpm, 8444, "admin", UserRole.Admin, auditDownload: false);
            second = bytes2;
        }

        Assert.Equal(Convert.ToHexString(SHA256.HashData(first)), Convert.ToHexString(SHA256.HashData(second)));
        Assert.True(first.Length > 1000);
    }

    private async Task<string> CreateTokenRawAsync()
    {
        await using var scope = _factory.Services.CreateAsyncScope();
        var tokens = scope.ServiceProvider.GetRequiredService<EnrollTokenService>();
        var (_, raw) = await tokens.CreateAsync("admin", UserRole.Admin, "r6-" + Guid.NewGuid().ToString("N")[..8], null, null);
        return raw;
    }

    private async Task<(EnrollHint Hint, X509Certificate2 Cert, Guid HostId)> EnrollAsync(
        string raw, string machineId, string hostname)
    {
        var client = AuthTestHelper.CreateClient(_factory);
        var (cert, _) = await EnrollRawAsync(client, raw, machineId, hostname, ["10.0.0.2"]);
        await using var scope = _factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
        var host = await db.Hosts.AsNoTracking().FirstAsync(h => h.MachineId == machineId);
        return (new EnrollHint(machineId), cert, host.Id);
    }

    private static async Task<(X509Certificate2 Cert, string Thumb)> EnrollRawAsync(
        HttpClient client, string raw, string machineId, string hostname, string[] ips)
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var csr = new CertificateRequest("CN=tmp", ecdsa, HashAlgorithmName.SHA256).CreateSigningRequestPem();
        var resp = await client.PostAsJsonAsync("/api/agent/enroll", new EnrollRequest
        {
            Token = raw,
            MachineId = machineId,
            Hostname = hostname,
            OsFamily = "Linux",
            OsName = "Linux",
            OsVersion = "6",
            AgentVersion = "0.12.5",
            IpAddresses = ips,
            CsrPem = csr,
        }, JsonOptions);
        var body = await resp.Content.ReadAsStringAsync();
        Assert.True(resp.IsSuccessStatusCode, body);
        var enroll = JsonSerializer.Deserialize<EnrollResponse>(body, JsonOptions)!;
        using var cert = X509Certificate2.CreateFromPem(enroll.CertificatePem);
        using var withKey = cert.CopyWithPrivateKey(ecdsa);
        var loaded = LoadPfx(withKey);
        var thumb = Convert.ToHexString(loaded.GetCertHash(HashAlgorithmName.SHA256));
        return (loaded, thumb);
    }

    private static X509Certificate2 LoadPfx(X509Certificate2 withKey) =>
        X509CertificateLoader.LoadPkcs12(
            withKey.Export(X509ContentType.Pfx),
            null,
            X509KeyStorageFlags.Exportable | X509KeyStorageFlags.UserKeySet);

    private static PollRequest Poll(string hostname) => new()
    {
        AgentVersion = "0.12.5",
        Hostname = hostname,
        OsName = "Linux",
        OsVersion = "6",
        IpAddresses = ["10.0.0.2"],
    };

    private static HttpRequestMessage Mtls(X509Certificate2 cert, HttpMethod method, string url, object? body)
    {
        var req = new HttpRequestMessage(method, url);
        req.Headers.Add(AgentMtlsMiddleware.TestClientCertHeader, Convert.ToBase64String(cert.Export(X509ContentType.Cert)));
        if (body is not null)
        {
            req.Content = JsonContent.Create(body, options: JsonOptions);
        }

        return req;
    }

    private static string? FindNfpm()
    {
        var baseDir = Path.Combine(AppContext.BaseDirectory, "tools");
        foreach (var name in new[] { "nfpm.exe", "nfpm" })
        {
            var p = Path.Combine(baseDir, name);
            if (File.Exists(p))
            {
                return p;
            }
        }

        var repo = FindRepoRoot();
        var cache = Path.Combine(repo, "tools", ".cache", "nfpm");
        if (!Directory.Exists(cache))
        {
            return null;
        }

        return Directory.GetFiles(cache, "nfpm.exe", SearchOption.AllDirectories).FirstOrDefault()
               ?? Directory.GetFiles(cache, "nfpm", SearchOption.AllDirectories).FirstOrDefault();
    }

    private static string? FindLinuxAgentBin()
    {
        var local = Path.Combine(AppContext.BaseDirectory, "agents", "linux-x64", "mkfw-agent");
        if (File.Exists(local))
        {
            return local;
        }

        var dist = Path.Combine(FindRepoRoot(), "dist");
        if (!Directory.Exists(dist))
        {
            return null;
        }

        return Directory.GetDirectories(dist)
            .Select(d => Path.Combine(d, "agent-linux-x64", "mkfw-agent"))
            .Where(File.Exists)
            .OrderByDescending(File.GetLastWriteTimeUtc)
            .FirstOrDefault();
    }

    private static void EnsureNfpmInBaseDirectory(string nfpm)
    {
        var destDir = Path.Combine(AppContext.BaseDirectory, "tools");
        Directory.CreateDirectory(destDir);
        var dest = Path.Combine(destDir, OperatingSystem.IsWindows() ? "nfpm.exe" : "nfpm");
        if (!File.Exists(dest))
        {
            File.Copy(nfpm, dest, overwrite: false);
        }
    }

    private static void EnsureLinuxAgentInBaseDirectory(string agentBin)
    {
        var destDir = Path.Combine(AppContext.BaseDirectory, "agents", "linux-x64");
        Directory.CreateDirectory(destDir);
        var dest = Path.Combine(destDir, "mkfw-agent");
        if (!File.Exists(dest))
        {
            File.Copy(agentBin, dest, overwrite: false);
        }
    }

    private static string FindRepoRoot()
    {
        var dir = AppContext.BaseDirectory;
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir, "MkFw.sln")))
            {
                return dir;
            }

            dir = Directory.GetParent(dir)?.FullName;
        }

        throw new InvalidOperationException("Корень репозитория не найден.");
    }

    private sealed record EnrollHint(string MachineId);
}
