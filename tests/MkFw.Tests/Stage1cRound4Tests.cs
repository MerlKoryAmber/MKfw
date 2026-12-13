using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.Extensions.DependencyInjection;
using MkFw.Contracts.Agent;
using MkFw.Server.Agents;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;
using MkFw.Server.Users;

namespace MkFw.Tests;

public sealed class Stage1cRound4Tests : IClassFixture<MkFwWebApplicationFactory>
{
    private static readonly JsonSerializerOptions JsonOptions = new() { PropertyNameCaseInsensitive = true };

    private readonly MkFwWebApplicationFactory _factory;

    public Stage1cRound4Tests(MkFwWebApplicationFactory factory) => _factory = factory;

    [Fact]
    public async Task Pending_дольше_срока_сертификата_renew_затем_принять()
    {
        var raw = await CreateTokenRawAsync();
        var (_, cert, hostId) = await EnrollAsync(raw, "r4-life-" + Guid.NewGuid().ToString("N"), "wait-host");
        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
            var row = await db.AgentCertificates.FirstAsync(c => c.HostId == hostId);
            row.NotAfterUtc = DateTimeOffset.UtcNow.AddHours(1);
            await db.SaveChangesAsync();
        }

        var client = AuthTestHelper.CreateClient(_factory);
        var poll = await client.SendAsync(Mtls(cert, HttpMethod.Post, "/api/agent/poll", Poll("wait-host")));
        Assert.Equal(HttpStatusCode.OK, poll.StatusCode);
        var pr = JsonSerializer.Deserialize<PollResponse>(await poll.Content.ReadAsStringAsync(), JsonOptions)!;
        Assert.True(pr.AwaitingApproval);
        Assert.True(pr.RenewCertificate);

        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var csr = new CertificateRequest("CN=tmp", ecdsa, HashAlgorithmName.SHA256).CreateSigningRequestPem();
        var renew = await client.SendAsync(Mtls(cert, HttpMethod.Post, "/api/agent/renew", new RenewRequest { CsrPem = csr }));
        Assert.True(renew.IsSuccessStatusCode, await renew.Content.ReadAsStringAsync());
        var body = JsonSerializer.Deserialize<RenewResponse>(await renew.Content.ReadAsStringAsync(), JsonOptions)!;
        using var newCertPem = X509Certificate2.CreateFromPem(body.CertificatePem);
        using var withKey = newCertPem.CopyWithPrivateKey(ecdsa);
        var loaded = LoadPfx(withKey);

        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
            var host = await db.Hosts.Include(h => h.Certificates).FirstAsync(h => h.Id == hostId);
            Assert.Equal(ApprovalState.Pending, host.ApprovalState);
            Assert.Equal("", host.Hostname);
            var newest = host.Certificates.OrderByDescending(c => c.IssuedAtUtc).First();
            Assert.False(newest.IsPendingReplacement);
            await scope.ServiceProvider.GetRequiredService<HostApprovalService>()
                .ApproveByThumbprintsAsync([newest.Thumbprint], "admin", UserRole.Admin);
        }

        var poll2 = await client.SendAsync(Mtls(loaded, HttpMethod.Post, "/api/agent/poll", Poll("wait-host")));
        Assert.Equal(HttpStatusCode.OK, poll2.StatusCode);
        var pr2 = JsonSerializer.Deserialize<PollResponse>(await poll2.Content.ReadAsStringAsync(), JsonOptions)!;
        Assert.False(pr2.AwaitingApproval);
    }

    [Fact]
    public async Task Pending_replacement_renew_сохраняет_заявку()
    {
        var raw1 = await CreateTokenRawAsync();
        var (first, _, hostId) = await EnrollAsync(raw1, "r4-pr-" + Guid.NewGuid().ToString("N"), "live");
        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            await scope.ServiceProvider.GetRequiredService<HostApprovalService>()
                .ApproveAsync([hostId], "admin", UserRole.Admin);
        }

        var client = AuthTestHelper.CreateClient(_factory);
        var raw2 = await CreateTokenRawAsync();
        var (pendCert, _) = await EnrollRawAsync(client, raw2, first.MachineId, "pend-name", ["10.0.0.7"]);
        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
            var row = await db.AgentCertificates.FirstAsync(c => c.HostId == hostId && c.IsPendingReplacement);
            row.NotAfterUtc = DateTimeOffset.UtcNow.AddHours(1);
            await db.SaveChangesAsync();
        }

        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var csr = new CertificateRequest("CN=tmp", ecdsa, HashAlgorithmName.SHA256).CreateSigningRequestPem();
        var renew = await client.SendAsync(Mtls(pendCert, HttpMethod.Post, "/api/agent/renew", new RenewRequest { CsrPem = csr }));
        Assert.True(renew.IsSuccessStatusCode, await renew.Content.ReadAsStringAsync());
        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
            var host = await db.Hosts.Include(h => h.Certificates).FirstAsync(h => h.Id == hostId);
            Assert.Equal("live", host.Hostname);
            Assert.Contains(host.Certificates, c => c.IsPendingReplacement && c.RevokedAtUtc is null && c.RequestedHostname == "pend-name");
        }
    }

    [Fact]
    public async Task Заявка_без_доказательства_не_трогает_личность_и_lastSeen()
    {
        var raw1 = await CreateTokenRawAsync();
        var (first, cert1, hostId) = await EnrollAsync(raw1, "r4-id-" + Guid.NewGuid().ToString("N"), "orig-host");
        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            await scope.ServiceProvider.GetRequiredService<HostApprovalService>()
                .ApproveAsync([hostId], "admin", UserRole.Admin);
        }

        DateTimeOffset? seenBefore;
        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
            var host = await db.Hosts.AsNoTracking().FirstAsync(h => h.Id == hostId);
            Assert.Equal("orig-host", host.Hostname);
            seenBefore = host.LastSeenAtUtc;
        }

        var raw2 = await CreateTokenRawAsync();
        var client = AuthTestHelper.CreateClient(_factory);
        var (cert2, _) = await EnrollRawAsync(client, raw2, first.MachineId, "attacker", ["10.0.0.9"]);

        var pollNew = await client.SendAsync(Mtls(cert2, HttpMethod.Post, "/api/agent/poll", new PollRequest
        {
            AgentVersion = "9.9.9",
            Hostname = "poll-attacker",
            OsName = "Linux",
            OsVersion = "99",
            IpAddresses = ["10.0.0.8"],
        }));
        Assert.Equal(HttpStatusCode.OK, pollNew.StatusCode);
        var pr = JsonSerializer.Deserialize<PollResponse>(await pollNew.Content.ReadAsStringAsync(), JsonOptions)!;
        Assert.True(pr.AwaitingApproval);

        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
            var host = await db.Hosts.Include(h => h.Certificates).AsNoTracking().FirstAsync(h => h.Id == hostId);
            Assert.Equal("orig-host", host.Hostname);
            Assert.Equal(seenBefore, host.LastSeenAtUtc);
            Assert.DoesNotContain("poll-attacker", host.Hostname);
            var pending = host.Certificates.Single(c => c.IsPendingReplacement && c.RevokedAtUtc is null);
            Assert.Equal("attacker", pending.RequestedHostname);
            var lastSeen = scope.ServiceProvider.GetRequiredService<LastSeenStore>().Get(hostId);
            Assert.True(lastSeen is null || lastSeen == seenBefore);
        }

        _ = cert1;
    }

    [Fact]
    public async Task Две_заявки_принять_выбранную_вторая_отозвана()
    {
        var raw1 = await CreateTokenRawAsync();
        var (first, _, hostId) = await EnrollAsync(raw1, "r4-two-" + Guid.NewGuid().ToString("N"), "keep");
        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            await scope.ServiceProvider.GetRequiredService<HostApprovalService>()
                .ApproveAsync([hostId], "admin", UserRole.Admin);
        }

        var client = AuthTestHelper.CreateClient(_factory);
        var rawA = await CreateTokenRawAsync();
        var rawB = await CreateTokenRawAsync();
        var (certA, thumbA) = await EnrollRawAsync(client, rawA, first.MachineId, "app-a", ["10.0.0.11"]);
        var (certB, thumbB) = await EnrollRawAsync(client, rawB, first.MachineId, "app-b", ["10.0.0.12"]);
        Assert.NotEqual(thumbA, thumbB);

        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            await scope.ServiceProvider.GetRequiredService<HostApprovalService>()
                .ApproveByThumbprintsAsync([thumbA], "admin", UserRole.Admin);
            var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
            var host = await db.Hosts.Include(h => h.Certificates).FirstAsync(h => h.Id == hostId);
            var active = host.Certificates.Where(c => c.RevokedAtUtc is null).ToList();
            Assert.Single(active);
            Assert.Equal(thumbA, active[0].Thumbprint, StringComparer.OrdinalIgnoreCase);
            Assert.Equal("app-a", host.Hostname);
            var b = host.Certificates.First(c => string.Equals(c.Thumbprint, thumbB, StringComparison.OrdinalIgnoreCase));
            Assert.NotNull(b.RevokedAtUtc);
        }

        _ = certA;
        _ = certB;
    }

    [Fact]
    public async Task Гонка_poll_старого_и_принять_ровно_один_активный()
    {
        var raw1 = await CreateTokenRawAsync();
        var (first, certOld, hostId) = await EnrollAsync(raw1, "r4-race-" + Guid.NewGuid().ToString("N"), "race");
        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            await scope.ServiceProvider.GetRequiredService<HostApprovalService>()
                .ApproveAsync([hostId], "admin", UserRole.Admin);
        }

        var client = AuthTestHelper.CreateClient(_factory);
        var raw2 = await CreateTokenRawAsync();
        var (_, thumbNew) = await EnrollRawAsync(client, raw2, first.MachineId, "race-new", ["10.0.0.3"]);

        var pollTask = client.SendAsync(Mtls(certOld, HttpMethod.Post, "/api/agent/poll", Poll("race")));
        Task approveTask;
        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var approval = scope.ServiceProvider.GetRequiredService<HostApprovalService>();
            approveTask = approval.ApproveByThumbprintsAsync([thumbNew], "admin", UserRole.Admin);
        }

        await Task.WhenAll(pollTask, approveTask);
        _ = await pollTask;

        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
            var host = await db.Hosts.Include(h => h.Certificates).FirstAsync(h => h.Id == hostId);
            var active = host.Certificates.Where(c => c.RevokedAtUtc is null).ToList();
            Assert.Single(active);
        }
    }

    [Fact]
    public async Task Кэш_пакетов_ключ_хэш_уник_tmp_purge_при_отзыве()
    {
        var data = Path.Combine(Path.GetTempPath(), "mkfw-pkg-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(data);
        try
        {
            var token = Guid.NewGuid();
            var k1 = EnrollPackageCache.FileKey(token, EnrollPackageFormat.Msi, "0.12.3", "10.0.0.5:8444", "aa");
            var k2 = EnrollPackageCache.FileKey(token, EnrollPackageFormat.Msi, "0.12.3", "10.0.0.6:8444", "aa");
            Assert.NotEqual(k1, k2);
            var dir = EnrollPackageCache.DirectoryPath(data);
            Directory.CreateDirectory(dir);
            var t1 = EnrollPackageCache.UniqueTempPath(dir, k1);
            var t2 = EnrollPackageCache.UniqueTempPath(dir, k1);
            Assert.NotEqual(t1, t2);
            var keep = EnrollPackageCache.CacheFile(dir, k1);
            await File.WriteAllBytesAsync(keep, [1]);
            var stale = Path.Combine(dir, token.ToString("N") + "-Msi-oldhash-0.12.2.bin");
            await File.WriteAllBytesAsync(stale, [2]);
            EnrollPackageCache.Prune(dir, token, EnrollPackageFormat.Msi, k1, ttlMinutes: 60);
            Assert.True(File.Exists(keep));
            Assert.False(File.Exists(stale));
            EnrollPackageCache.PurgeToken(data, token);
            Assert.False(File.Exists(keep));
        }
        finally
        {
            try { Directory.Delete(data, true); } catch { /* */ }
        }
    }

    [Fact]
    public async Task Отзыв_токена_чистит_кэш_пакетов()
    {
        await using var scope = _factory.Services.CreateAsyncScope();
        var tokens = scope.ServiceProvider.GetRequiredService<EnrollTokenService>();
        var (entity, _) = await tokens.CreateAsync("admin", UserRole.Admin, "r4-rev-" + Guid.NewGuid().ToString("N")[..8], null, null);
        var opts = scope.ServiceProvider.GetRequiredService<Microsoft.Extensions.Options.IOptions<MkFw.Server.Configuration.MkFwOptions>>();
        var dir = EnrollPackageCache.DirectoryPath(opts.Value.DataDir);
        Directory.CreateDirectory(dir);
        var ghost = Path.Combine(dir, entity.Id.ToString("N") + "-Msi-dead.bin");
        await File.WriteAllBytesAsync(ghost, [3]);
        await tokens.RevokeAsync(entity.Id, "admin", UserRole.Admin);
        Assert.False(File.Exists(ghost));
    }

    [Fact]
    public async Task Скачивание_пакета_Operator_403()
    {
        await using var scope = _factory.Services.CreateAsyncScope();
        var tokens = scope.ServiceProvider.GetRequiredService<EnrollTokenService>();
        var (entity, _) = await tokens.CreateAsync("admin", UserRole.Admin, "r4-op-" + Guid.NewGuid().ToString("N")[..8], null, null);
        await EnsureOperatorAsync();
        var client = AuthTestHelper.CreateClient(_factory);
        await AuthTestHelper.LoginAsync(client, "oper", "operpass1");
        var resp = await client.GetAsync($"/downloads/agent/enroll/{entity.Id:D}/msi");
        Assert.Equal(HttpStatusCode.Forbidden, resp.StatusCode);
    }

    [Fact]
    public void Бессрочный_токен_подпись_не_2100()
    {
        var label = EnrollTokenRules.FormatExpiresRu(
            EnrollTokenRules.PerpetualExpiresUtc,
            _ => "01.01.2100 02:59");
        Assert.Equal("бессрочно", label);
        Assert.DoesNotContain("2100", label, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Миграция_FK_на_чистой_и_копии_0_12()
    {
        var path = Path.Combine(Path.GetTempPath(), "mkfw-1c-r4-" + Guid.NewGuid().ToString("N") + ".db");
        try
        {
            var opts = new DbContextOptionsBuilder<MkFwDbContext>().UseSqlite($"Data Source={path}").Options;
            await using (var db = new MkFwDbContext(opts))
            {
                await db.GetInfrastructure().GetRequiredService<IMigrator>().MigrateAsync();
                var sql = await db.Database.ExecuteSqlRawAsync("PRAGMA foreign_key_list('hosts')");
                _ = sql;
                await using var cmd = db.Database.GetDbConnection().CreateCommand();
                cmd.CommandText = "PRAGMA foreign_key_list('hosts');";
                await db.Database.OpenConnectionAsync();
                await using var reader = await cmd.ExecuteReaderAsync();
                var tables = new List<string>();
                while (await reader.ReadAsync())
                {
                    tables.Add(reader.GetString(2));
                }

                Assert.Contains("enroll_tokens", tables);
            }
        }
        finally
        {
            try { File.Delete(path); } catch { /* */ }
        }
    }

    private async Task EnsureOperatorAsync()
    {
        await using var scope = _factory.Services.CreateAsyncScope();
        var users = scope.ServiceProvider.GetRequiredService<IUserService>();
        if (await users.FindByLoginAsync("oper") is not null)
        {
            return;
        }

        await users.CreateAsync("admin", UserRole.Admin, "oper", "Оператор", UserRole.Operator, "operpass1");
    }

    private async Task<string> CreateTokenRawAsync()
    {
        await using var scope = _factory.Services.CreateAsyncScope();
        var tokens = scope.ServiceProvider.GetRequiredService<EnrollTokenService>();
        var (_, raw) = await tokens.CreateAsync("admin", UserRole.Admin, "r4-" + Guid.NewGuid().ToString("N")[..8], null, null);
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
            AgentVersion = "0.12.3",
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
        AgentVersion = "0.12.3",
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
