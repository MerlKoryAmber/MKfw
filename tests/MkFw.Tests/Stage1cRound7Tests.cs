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

public sealed class Stage1cRound7Tests : IClassFixture<MkFwWebApplicationFactory>
{
    private static readonly JsonSerializerOptions JsonOptions = new() { PropertyNameCaseInsensitive = true };

    private readonly MkFwWebApplicationFactory _factory;

    public Stage1cRound7Tests(MkFwWebApplicationFactory factory) => _factory = factory;

    [Fact]
    public async Task Принять_после_потерянного_renew_poll_старым_200_затем_новые_отзывают_старые()
    {
        var raw = await CreateTokenRawAsync();
        var (_, cert, hostId) = await EnrollAsync(raw, "r7-lost-" + Guid.NewGuid().ToString("N"), "wait-r7");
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
        using var ecdsa1 = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var csr1 = new CertificateRequest("CN=tmp", ecdsa1, HashAlgorithmName.SHA256).CreateSigningRequestPem();
        var renew1 = await client.SendAsync(Mtls(cert, HttpMethod.Post, "/api/agent/renew", new RenewRequest { CsrPem = csr1 }));
        Assert.True(renew1.IsSuccessStatusCode, await renew1.Content.ReadAsStringAsync());

        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            await scope.ServiceProvider.GetRequiredService<HostApprovalService>()
                .ApproveByThumbprintsAsync([firstThumb], "admin", UserRole.Admin);
        }

        var pollOld = await client.SendAsync(Mtls(cert, HttpMethod.Post, "/api/agent/poll", Poll("wait-r7")));
        Assert.Equal(HttpStatusCode.OK, pollOld.StatusCode);
        var prOld = JsonSerializer.Deserialize<PollResponse>(await pollOld.Content.ReadAsStringAsync(), JsonOptions)!;
        Assert.False(prOld.AwaitingApproval);

        using var ecdsa2 = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var csr2 = new CertificateRequest("CN=tmp", ecdsa2, HashAlgorithmName.SHA256).CreateSigningRequestPem();
        var renew2 = await client.SendAsync(Mtls(cert, HttpMethod.Post, "/api/agent/renew", new RenewRequest { CsrPem = csr2 }));
        Assert.Equal(HttpStatusCode.OK, renew2.StatusCode);
        var body2 = JsonSerializer.Deserialize<RenewResponse>(await renew2.Content.ReadAsStringAsync(), JsonOptions)!;
        using var pem2 = X509Certificate2.CreateFromPem(body2.CertificatePem);
        using var with2 = pem2.CopyWithPrivateKey(ecdsa2);
        var latest = LoadPfx(with2);
        var latestThumb = Convert.ToHexString(latest.GetCertHash(HashAlgorithmName.SHA256));

        var pollNew = await client.SendAsync(Mtls(latest, HttpMethod.Post, "/api/agent/poll", Poll("wait-r7")));
        Assert.Equal(HttpStatusCode.OK, pollNew.StatusCode);

        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
            var host = await db.Hosts.Include(h => h.Certificates).FirstAsync(h => h.Id == hostId);
            var live = host.Certificates.Where(c => c.RevokedAtUtc is null).ToList();
            Assert.Single(live);
            Assert.Equal(latestThumb, live[0].Thumbprint, StringComparer.OrdinalIgnoreCase);
        }
    }

    [Fact]
    public async Task Пять_потерянных_renew_живых_сертификатов_заявки_не_больше_двух()
    {
        var raw = await CreateTokenRawAsync();
        var (_, cert, hostId) = await EnrollAsync(raw, "r7-orph-" + Guid.NewGuid().ToString("N"), "orph-r7");
        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
            var row = await db.AgentCertificates.FirstAsync(c => c.HostId == hostId);
            row.NotAfterUtc = DateTimeOffset.UtcNow.AddHours(1);
            await db.SaveChangesAsync();
        }

        var client = AuthTestHelper.CreateClient(_factory);
        for (var i = 0; i < 5; i++)
        {
            using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var csr = new CertificateRequest("CN=tmp", ecdsa, HashAlgorithmName.SHA256).CreateSigningRequestPem();
            var renew = await client.SendAsync(Mtls(cert, HttpMethod.Post, "/api/agent/renew", new RenewRequest { CsrPem = csr }));
            Assert.True(renew.IsSuccessStatusCode, await renew.Content.ReadAsStringAsync());
            await Task.Delay(15);
        }

        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
            var host = await db.Hosts.Include(h => h.Certificates).FirstAsync(h => h.Id == hostId);
            var appId = host.Certificates.First(c => string.Equals(
                c.Thumbprint,
                Convert.ToHexString(cert.GetCertHash(HashAlgorithmName.SHA256)),
                StringComparison.OrdinalIgnoreCase)).ApplicationId;
            var live = host.Certificates.Count(c => c.RevokedAtUtc is null && c.ApplicationId == appId);
            Assert.True(live <= 2, $"живых сертификатов заявки: {live}");
        }
    }

    [Fact]
    public async Task Гонка_принять_P_и_renew_A_живые_только_у_принятой_заявки()
    {
        var raw = await CreateTokenRawAsync();
        var (first, certA, hostId) = await EnrollAsync(raw, "r7-race-" + Guid.NewGuid().ToString("N"), "race-a");
        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
            await scope.ServiceProvider.GetRequiredService<HostApprovalService>()
                .ApproveAsync([hostId], "admin", UserRole.Admin);
            var row = await db.AgentCertificates.FirstAsync(c => c.HostId == hostId && c.RevokedAtUtc == null);
            row.NotAfterUtc = DateTimeOffset.UtcNow.AddHours(1);
            await db.SaveChangesAsync();
        }

        var client = AuthTestHelper.CreateClient(_factory);
        var rawP = await CreateTokenRawAsync();
        var (_, thumbP) = await EnrollRawAsync(client, rawP, first.MachineId, "race-p", ["10.0.0.8"]);
        Guid appP;
        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
            appP = (await db.AgentCertificates.FirstAsync(c => c.Thumbprint == thumbP)).ApplicationId;
        }

        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var csr = new CertificateRequest("CN=tmp", ecdsa, HashAlgorithmName.SHA256).CreateSigningRequestPem();
        var renewTask = client.SendAsync(Mtls(certA, HttpMethod.Post, "/api/agent/renew", new RenewRequest { CsrPem = csr }));
        Task approveTask;
        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var approval = scope.ServiceProvider.GetRequiredService<HostApprovalService>();
            approveTask = approval.ApproveByThumbprintsAsync([thumbP], "admin", UserRole.Admin);
        }

        try
        {
            await Task.WhenAll(renewTask, approveTask);
        }
        catch (InvalidOperationException)
        {
            // заявка изменилась параллельно — повтор «Принять»
        }

        try
        {
            await using var retry = _factory.Services.CreateAsyncScope();
            await retry.ServiceProvider.GetRequiredService<HostApprovalService>()
                .ApproveByThumbprintsAsync([thumbP], "admin", UserRole.Admin);
        }
        catch (InvalidOperationException ex) when (ex.Message.Contains("устарела", StringComparison.OrdinalIgnoreCase)
                                                    || ex.Message.Contains("параллельно", StringComparison.OrdinalIgnoreCase))
        {
            // P уже принята или отозвана гонкой — ниже проверка живых
        }

        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
            var host = await db.Hosts.Include(h => h.Certificates).FirstAsync(h => h.Id == hostId);
            var live = host.Certificates.Where(c => c.RevokedAtUtc is null).ToList();
            Assert.NotEmpty(live);
            Assert.All(live, c => Assert.Equal(appP, c.ApplicationId));
            Assert.Equal(ApprovalState.Approved, host.ApprovalState);
        }
    }

    [Fact]
    public async Task Потерянный_reenroll_с_mTLS_повтор_снова_proof_mtls()
    {
        var raw1 = await CreateTokenRawAsync();
        var (first, cert1, hostId) = await EnrollAsync(raw1, "r7-re-" + Guid.NewGuid().ToString("N"), "same");
        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            await scope.ServiceProvider.GetRequiredService<HostApprovalService>()
                .ApproveAsync([hostId], "admin", UserRole.Admin);
        }

        var raw2 = await CreateTokenRawAsync();
        var client = AuthTestHelper.CreateClient(_factory);
        var firstRe = await EnrollWithCertAsync(client, raw2, first.MachineId, "same", cert1);
        Assert.True(firstRe.IsSuccessStatusCode, await firstRe.Content.ReadAsStringAsync());

        var raw3 = await CreateTokenRawAsync();
        var secondRe = await EnrollWithCertAsync(client, raw3, first.MachineId, "same", cert1);
        Assert.True(secondRe.IsSuccessStatusCode, await secondRe.Content.ReadAsStringAsync());

        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
            var host = await db.Hosts.Include(h => h.Certificates).FirstAsync(h => h.Id == hostId);
            var oldThumb = Convert.ToHexString(cert1.GetCertHash(HashAlgorithmName.SHA256));
            var old = host.Certificates.First(c => string.Equals(c.Thumbprint, oldThumb, StringComparison.OrdinalIgnoreCase));
            Assert.Null(old.RevokedAtUtc);
            Assert.DoesNotContain(host.Certificates, c => c.RevokedAtUtc is null && c.IsPendingReplacement);
        }
    }

    [Fact]
    public async Task Миграция_ApplicationId_upper_фильтр_SQL()
    {
        var path = Path.Combine(Path.GetTempPath(), "mkfw-1c-r7-" + Guid.NewGuid().ToString("N") + ".db");
        try
        {
            var opts = new DbContextOptionsBuilder<MkFwDbContext>().UseSqlite($"Data Source={path}").Options;
            var hostId = Guid.NewGuid();
            var appId = Guid.NewGuid();
            var lower = appId.ToString("D").ToLowerInvariant();
            var upper = appId.ToString("D").ToUpperInvariant();
            var ticks = DateTimeOffset.UtcNow.UtcTicks;
            await using (var db = new MkFwDbContext(opts))
            {
                var migrator = db.GetInfrastructure().GetRequiredService<IMigrator>();
                await migrator.MigrateAsync("20261213192253_AddCertApplicationIdStage1c");
                var nHost = await db.Database.ExecuteSqlInterpolatedAsync(
                    $"""
                    INSERT INTO hosts (Id, MachineId, Hostname, OsFamily, OsName, OsVersion, IpAddresses, AgentVersion,
                      Mode, ModeInherited, InboundDefault, InboundDefaultInherited, DesiredVersion, AppliedVersion,
                      ApplyStatus, DuplicateSuspected, EnrolledAtUtc, IsRevoked, NetStatsOverride, NetStatsStatus,
                      ApprovalState, ApprovalRevision)
                    VALUES ({hostId.ToString()}, {"r7-mig"}, {"r7-mig"}, {"Linux"}, {"Linux"}, {"1"}, {"[]"}, {"0.12.6"},
                      {"MonitorOnly"}, {0}, {"AsIs"}, {0}, {0L}, {0L}, {"None"}, {0}, {ticks}, {0}, {"Inherit"}, {"Unknown"},
                      {"Approved"}, {0})
                    """);
                Assert.Equal(1, nHost);
                var nCert = await db.Database.ExecuteSqlInterpolatedAsync(
                    $"""
                    INSERT INTO agent_certificates (Thumbprint, HostId, ApplicationId, SerialNumber,
                      NotBeforeUtc, NotAfterUtc, IssuedAtUtc, IsPendingReplacement)
                    VALUES ({("R7" + Guid.NewGuid().ToString("N") + Guid.NewGuid().ToString("N")[..30]).ToUpperInvariant()}, {hostId.ToString()}, {lower},
                      {"01"}, {ticks}, {ticks}, {ticks}, {0})
                    """);
                Assert.Equal(1, nCert);
            }

            await using (var db = new MkFwDbContext(opts))
            {
                await db.GetInfrastructure().GetRequiredService<IMigrator>().MigrateAsync();
                var found = await db.AgentCertificates.AsNoTracking().CountAsync(c => c.ApplicationId == appId);
                Assert.Equal(1, found);
                var sqlCount = await db.Database
                    .SqlQueryRaw<int>(
                        "SELECT COUNT(*) AS Value FROM agent_certificates WHERE ApplicationId = {0}",
                        upper)
                    .ToListAsync();
                Assert.Equal(1, sqlCount[0]);
            }
        }
        finally
        {
            try { File.Delete(path); } catch { /* */ }
        }
    }

    [Fact]
    public async Task Принять_заявку_без_живого_сертификата_не_принято()
    {
        var raw = await CreateTokenRawAsync();
        var (_, _, hostId) = await EnrollAsync(raw, "r7-stale-" + Guid.NewGuid().ToString("N"), "stale");
        string thumb;
        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
            var row = await db.AgentCertificates.FirstAsync(c => c.HostId == hostId);
            thumb = row.Thumbprint;
            row.RevokedAtUtc = DateTimeOffset.UtcNow;
            await db.SaveChangesAsync();
        }

        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var ex = await Assert.ThrowsAsync<InvalidOperationException>(() =>
                scope.ServiceProvider.GetRequiredService<HostApprovalService>()
                    .ApproveByThumbprintsAsync([thumb], "admin", UserRole.Admin));
            Assert.Equal("Заявка устарела: у неё нет действующего сертификата", ex.Message);
            var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
            var host = await db.Hosts.AsNoTracking().FirstAsync(h => h.Id == hostId);
            Assert.Equal(ApprovalState.Pending, host.ApprovalState);
        }
    }

    private async Task<string> CreateTokenRawAsync()
    {
        await using var scope = _factory.Services.CreateAsyncScope();
        var tokens = scope.ServiceProvider.GetRequiredService<EnrollTokenService>();
        var (_, raw) = await tokens.CreateAsync("admin", UserRole.Admin, "r7-" + Guid.NewGuid().ToString("N")[..8], null, null);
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
            AgentVersion = "0.12.6",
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

    private static async Task<HttpResponseMessage> EnrollWithCertAsync(
        HttpClient client, string raw, string machineId, string hostname, X509Certificate2 clientCert)
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var csr = new CertificateRequest("CN=tmp", ecdsa, HashAlgorithmName.SHA256).CreateSigningRequestPem();
        var req = new HttpRequestMessage(HttpMethod.Post, "/api/agent/enroll")
        {
            Content = JsonContent.Create(new EnrollRequest
            {
                Token = raw,
                MachineId = machineId,
                Hostname = hostname,
                OsFamily = "Linux",
                OsName = "Linux",
                OsVersion = "6",
                AgentVersion = "0.12.6",
                IpAddresses = ["10.0.0.1"],
                CsrPem = csr,
            }, options: JsonOptions),
        };
        req.Headers.Add(AgentMtlsMiddleware.TestClientCertHeader, Convert.ToBase64String(clientCert.Export(X509ContentType.Cert)));
        return await client.SendAsync(req);
    }

    private static X509Certificate2 LoadPfx(X509Certificate2 withKey) =>
        X509CertificateLoader.LoadPkcs12(
            withKey.Export(X509ContentType.Pfx),
            null,
            X509KeyStorageFlags.Exportable | X509KeyStorageFlags.UserKeySet);

    private static PollRequest Poll(string hostname) => new()
    {
        AgentVersion = "0.12.6",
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
