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
using MkFw.Server.Settings;
using MkFw.Server.Users;

namespace MkFw.Tests;

public sealed class Stage1cRound5Tests : IClassFixture<MkFwWebApplicationFactory>
{
    private static readonly JsonSerializerOptions JsonOptions = new() { PropertyNameCaseInsensitive = true };

    private readonly MkFwWebApplicationFactory _factory;

    public Stage1cRound5Tests(MkFwWebApplicationFactory factory) => _factory = factory;

    [Fact]
    public async Task Pending_renew_одна_заявка_принять_poll_новым_200()
    {
        var raw = await CreateTokenRawAsync();
        var (_, cert, hostId) = await EnrollAsync(raw, "r5-one-" + Guid.NewGuid().ToString("N"), "wait-r5");
        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
            var row = await db.AgentCertificates.FirstAsync(c => c.HostId == hostId);
            row.NotAfterUtc = DateTimeOffset.UtcNow.AddHours(1);
            await db.SaveChangesAsync();
        }

        var client = AuthTestHelper.CreateClient(_factory);
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var csr = new CertificateRequest("CN=tmp", ecdsa, HashAlgorithmName.SHA256).CreateSigningRequestPem();
        var renew = await client.SendAsync(Mtls(cert, HttpMethod.Post, "/api/agent/renew", new RenewRequest { CsrPem = csr }));
        Assert.True(renew.IsSuccessStatusCode, await renew.Content.ReadAsStringAsync());
        var body = JsonSerializer.Deserialize<RenewResponse>(await renew.Content.ReadAsStringAsync(), JsonOptions)!;
        using var newCertPem = X509Certificate2.CreateFromPem(body.CertificatePem);
        using var withKey = newCertPem.CopyWithPrivateKey(ecdsa);
        var loaded = LoadPfx(withKey);
        var newThumb = Convert.ToHexString(loaded.GetCertHash(HashAlgorithmName.SHA256));

        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
            var host = await db.Hosts.Include(h => h.Certificates).FirstAsync(h => h.Id == hostId);
            var live = host.Certificates.Where(c => c.RevokedAtUtc is null).ToList();
            Assert.Contains(live, c => string.Equals(c.Thumbprint, newThumb, StringComparison.OrdinalIgnoreCase));
            var items = await scope.ServiceProvider.GetRequiredService<HostAdminService>().ListAsync();
            var row = items.First(h => h.Id == hostId);
            Assert.Single(row.PendingApplications ?? []);
            await scope.ServiceProvider.GetRequiredService<HostApprovalService>()
                .ApproveByThumbprintsAsync([newThumb], "admin", UserRole.Admin);
        }

        var poll = await client.SendAsync(Mtls(loaded, HttpMethod.Post, "/api/agent/poll", Poll("wait-r5")));
        Assert.Equal(HttpStatusCode.OK, poll.StatusCode);
        var pr = JsonSerializer.Deserialize<PollResponse>(await poll.Content.ReadAsStringAsync(), JsonOptions)!;
        Assert.False(pr.AwaitingApproval);
    }

    [Fact]
    public void PackageCode_детерминированный_разные_токены_разный_код()
    {
        var a = MsiInstallerCodes.PackageCode("token-a", "10.0.0.5:8444", "aa", "0.12.4");
        var b = MsiInstallerCodes.PackageCode("token-a", "10.0.0.5:8444", "aa", "0.12.4");
        var c = MsiInstallerCodes.PackageCode("token-b", "10.0.0.5:8444", "aa", "0.12.4");
        var pa = MsiInstallerCodes.ProductCode("token-a", "10.0.0.5:8444", "aa", "0.12.4");
        var pc = MsiInstallerCodes.ProductCode("token-b", "10.0.0.5:8444", "aa", "0.12.4");
        Assert.Equal(a, b);
        Assert.NotEqual(a, c);
        Assert.NotEqual(pa, pc);
        Assert.NotEqual(a, pa);
        Assert.Equal(MsiInstallerCodes.AgentUpgradeCode, MsiInstallerCodes.AgentUpgradeCode);
    }

    [Fact]
    public async Task Кэш_prune_не_трогает_чужой_tmp()
    {
        var data = Path.Combine(Path.GetTempPath(), "mkfw-pkg5-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(data);
        try
        {
            var token = Guid.NewGuid();
            var k1 = EnrollPackageCache.FileKey(token, EnrollPackageFormat.Msi, "0.12.4", "10.0.0.5:8444", "aa");
            var dir = EnrollPackageCache.DirectoryPath(data);
            Directory.CreateDirectory(dir);
            var keep = EnrollPackageCache.CacheFile(dir, k1);
            await File.WriteAllBytesAsync(keep, [1]);
            var foreignTmp = Path.Combine(dir, token.ToString("N") + "-Msi-deadhash-0.12.3." + Guid.NewGuid().ToString("N") + ".tmp");
            await File.WriteAllBytesAsync(foreignTmp, [9]);
            EnrollPackageCache.Prune(dir, token, EnrollPackageFormat.Msi, k1, ttlMinutes: 60);
            Assert.True(File.Exists(keep));
            Assert.True(File.Exists(foreignTmp));
        }
        finally
        {
            try { Directory.Delete(data, true); } catch { /* */ }
        }
    }

    [Fact]
    public async Task Кэш_чтение_после_удаления_пересобирает()
    {
        var data = Path.Combine(Path.GetTempPath(), "mkfw-pkg5r-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(data);
        try
        {
            var dir = EnrollPackageCache.DirectoryPath(data);
            Directory.CreateDirectory(dir);
            var file = Path.Combine(dir, "gone.bin");
            await File.WriteAllBytesAsync(file, [1, 2, 3]);
            File.Delete(file);
            var hit = await EnrollPackageCache.TryReadFreshAsync(file, ttlMinutes: 60, CancellationToken.None);
            Assert.Null(hit);
        }
        finally
        {
            try { Directory.Delete(data, true); } catch { /* */ }
        }
    }

    [Fact]
    public async Task Pending_poll_пишет_опрос_заявки_не_LastSeen()
    {
        var raw = await CreateTokenRawAsync();
        var (_, cert, hostId) = await EnrollAsync(raw, "r5-seen-" + Guid.NewGuid().ToString("N"), "new-pending");
        var client = AuthTestHelper.CreateClient(_factory);
        var poll = await client.SendAsync(Mtls(cert, HttpMethod.Post, "/api/agent/poll", Poll("new-pending")));
        Assert.Equal(HttpStatusCode.OK, poll.StatusCode);

        await using var scope = _factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
        var host = await db.Hosts.Include(h => h.Certificates).AsNoTracking().FirstAsync(h => h.Id == hostId);
        Assert.Null(host.LastSeenAtUtc);
        var app = host.Certificates.Single(c => c.RevokedAtUtc is null);
        Assert.NotNull(app.LastPolledAtUtc);
        var items = await scope.ServiceProvider.GetRequiredService<HostAdminService>().ListAsync();
        var row = items.First(h => h.Id == hostId);
        Assert.Equal(HostConnectionStatus.Offline, row.Status);
        var pending = Assert.Single(row.PendingApplications ?? []);
        Assert.NotNull(pending.LastPolledAtUtc);
        Assert.Equal(HostConnectionStatus.Online, pending.PollStatus);
    }

    [Fact]
    public async Task Reject_увеличивает_ревизию_Approve_со_старой_отклонён()
    {
        var raw = await CreateTokenRawAsync();
        var (_, _, hostId) = await EnrollAsync(raw, "r5-rev-" + Guid.NewGuid().ToString("N"), "rej");

        await using var scopeApprove = _factory.Services.CreateAsyncScope();
        var dbApprove = scopeApprove.ServiceProvider.GetRequiredService<MkFwDbContext>();
        var tracked = await dbApprove.Hosts.Include(h => h.Certificates).FirstAsync(h => h.Id == hostId);
        var thumb = tracked.Certificates.First().Thumbprint;
        var before = tracked.ApprovalRevision;

        await using (var scopeReject = _factory.Services.CreateAsyncScope())
        {
            await scopeReject.ServiceProvider.GetRequiredService<HostApprovalService>()
                .RejectAsync([hostId], "admin", UserRole.Admin);
        }

        await using (var check = _factory.Services.CreateAsyncScope())
        {
            var db = check.ServiceProvider.GetRequiredService<MkFwDbContext>();
            var host = await db.Hosts.AsNoTracking().FirstAsync(h => h.Id == hostId);
            Assert.True(host.ApprovalRevision > before);
            Assert.Equal(ApprovalState.Rejected, host.ApprovalState);
        }

        var thrown = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            scopeApprove.ServiceProvider.GetRequiredService<HostApprovalService>()
                .ApproveByThumbprintsAsync([thumb], "admin", UserRole.Admin));
        Assert.Contains("параллельно", thrown.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Гонка_renew_и_принять_ровно_один_активный()
    {
        var raw = await CreateTokenRawAsync();
        var (_, cert, hostId) = await EnrollAsync(raw, "r5-race-" + Guid.NewGuid().ToString("N"), "race5");
        string thumb;
        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
            var row = await db.AgentCertificates.FirstAsync(c => c.HostId == hostId);
            row.NotAfterUtc = DateTimeOffset.UtcNow.AddHours(1);
            thumb = row.Thumbprint;
            await db.SaveChangesAsync();
        }

        var client = AuthTestHelper.CreateClient(_factory);
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var csr = new CertificateRequest("CN=tmp", ecdsa, HashAlgorithmName.SHA256).CreateSigningRequestPem();
        var renewTask = client.SendAsync(Mtls(cert, HttpMethod.Post, "/api/agent/renew", new RenewRequest { CsrPem = csr }));
        Task approveTask;
        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var approval = scope.ServiceProvider.GetRequiredService<HostApprovalService>();
            approveTask = approval.ApproveByThumbprintsAsync([thumb], "admin", UserRole.Admin);
        }

        try
        {
            await Task.WhenAll(renewTask, approveTask);
        }
        catch (InvalidOperationException)
        {
            // заявка изменилась параллельно
        }

        var renewResp = await renewTask;
        if (renewResp.IsSuccessStatusCode)
        {
            var body = JsonSerializer.Deserialize<RenewResponse>(await renewResp.Content.ReadAsStringAsync(), JsonOptions)!;
            using var pem = X509Certificate2.CreateFromPem(body.CertificatePem);
            using var withKey = pem.CopyWithPrivateKey(ecdsa);
            var loaded = LoadPfx(withKey);
            var poll = await client.SendAsync(Mtls(loaded, HttpMethod.Post, "/api/agent/poll", Poll("race5")));
            Assert.Equal(HttpStatusCode.OK, poll.StatusCode);
        }

        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
            var host = await db.Hosts.Include(h => h.Certificates).FirstAsync(h => h.Id == hostId);
            var active = host.Certificates.Where(c => c.RevokedAtUtc is null).ToList();
            Assert.Single(active);
        }
    }

    [Fact]
    public async Task Автоотклонение_заявок_старше_N_дней()
    {
        var def = SettingRegistry.GetRequired(SettingRegistry.AgentApprovalAutoRejectDaysKey);
        Assert.Equal(0, SettingRegistry.AgentApprovalAutoRejectDaysDefault);
        Assert.Equal("0", def.DefaultValue);
        Assert.Equal("Агенты", def.GroupNameRu);

        var raw = await CreateTokenRawAsync();
        var (_, _, hostId) = await EnrollAsync(raw, "r5-auto-" + Guid.NewGuid().ToString("N"), "old-app");
        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
            var cert = await db.AgentCertificates.FirstAsync(c => c.HostId == hostId);
            cert.RequestedAtUtc = DateTimeOffset.UtcNow.AddDays(-10);
            await db.SaveChangesAsync();
            var n = await scope.ServiceProvider.GetRequiredService<HostApprovalService>()
                .RejectExpiredApplicationsAsync(7);
            Assert.Equal(1, n);
            var host = await db.Hosts.AsNoTracking().FirstAsync(h => h.Id == hostId);
            Assert.Equal(ApprovalState.Rejected, host.ApprovalState);
        }
    }

    [Fact]
    public async Task PurgeInvalidTokens_удаляет_кэш_просроченных()
    {
        var data = Path.Combine(Path.GetTempPath(), "mkfw-pkg5p-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(data);
        try
        {
            var valid = Guid.NewGuid();
            var dead = Guid.NewGuid();
            var dir = EnrollPackageCache.DirectoryPath(data);
            Directory.CreateDirectory(dir);
            var keep = Path.Combine(dir, valid.ToString("N") + "-Msi-x-0.12.4.bin");
            var drop = Path.Combine(dir, dead.ToString("N") + "-Msi-x-0.12.4.bin");
            await File.WriteAllBytesAsync(keep, [1]);
            await File.WriteAllBytesAsync(drop, [2]);
            EnrollPackageCache.PurgeInvalidTokens(data, [valid]);
            Assert.True(File.Exists(keep));
            Assert.False(File.Exists(drop));
        }
        finally
        {
            try { Directory.Delete(data, true); } catch { /* */ }
        }
    }

    private async Task<string> CreateTokenRawAsync()
    {
        await using var scope = _factory.Services.CreateAsyncScope();
        var tokens = scope.ServiceProvider.GetRequiredService<EnrollTokenService>();
        var (_, raw) = await tokens.CreateAsync("admin", UserRole.Admin, "r5-" + Guid.NewGuid().ToString("N")[..8], null, null);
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
            AgentVersion = "0.12.4",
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
        AgentVersion = "0.12.4",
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

    private sealed record EnrollHint(string MachineId);
}
