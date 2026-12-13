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
using MkFw.Contracts.Apply;
using MkFw.Server.Agents;
using MkFw.Server.Agents.Apply;
using MkFw.Server.Audit;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;
using MkFw.Server.Users;

namespace MkFw.Tests;

public sealed class Stage1cRound2Tests : IClassFixture<MkFwWebApplicationFactory>
{
    private static readonly JsonSerializerOptions JsonOptions = new() { PropertyNameCaseInsensitive = true };

    private readonly MkFwWebApplicationFactory _factory;

    public Stage1cRound2Tests(MkFwWebApplicationFactory factory) => _factory = factory;

    [Fact]
    public async Task Pending_на_эндпоинтах_8444_кроме_poll_и_renew()
    {
        var raw = await CreateTokenRawAsync();
        var (_, cert, _) = await EnrollPendingAsync(raw);
        var client = AuthTestHelper.CreateClient(_factory);

        var poll = await client.SendAsync(Mtls(cert, HttpMethod.Post, "/api/agent/poll", new PollRequest
        {
            AgentVersion = "0.12.1",
            Hostname = "p",
            OsVersion = "1",
            IpAddresses = ["10.0.0.1"],
        }));
        Assert.Equal(HttpStatusCode.OK, poll.StatusCode);
        var pr = JsonSerializer.Deserialize<PollResponse>(await poll.Content.ReadAsStringAsync(), JsonOptions)!;
        Assert.True(pr.AwaitingApproval);

        var state = await client.SendAsync(Mtls(cert, HttpMethod.Post, "/api/agent/state", new AgentStateRequest
        {
            Backend = "nft",
            RulesHash = "a",
            PortsHash = "b",
            CollectedAtUtc = DateTimeOffset.UtcNow,
            ListeningPorts = [],
            Firewall = new FirewallPayload { Rules = [] },
        }));
        Assert.Equal(HttpStatusCode.Forbidden, state.StatusCode);
        Assert.Contains("awaiting_approval", await state.Content.ReadAsStringAsync(), StringComparison.OrdinalIgnoreCase);

        var net = await client.SendAsync(Mtls(cert, HttpMethod.Post, "/api/agent/netstats", new NetStatsBatchRequest
        {
            Connections = [],
        }));
        Assert.Equal(HttpStatusCode.Forbidden, net.StatusCode);

        var desired = await client.SendAsync(Mtls(cert, HttpMethod.Get, "/api/agent/desired", (object?)null));
        Assert.Equal(HttpStatusCode.Forbidden, desired.StatusCode);

        var apply = await client.SendAsync(Mtls(cert, HttpMethod.Post, "/api/agent/apply-result", new ApplyResultRequest
        {
            Version = 1,
            Status = "Applied",
        }));
        Assert.Equal(HttpStatusCode.Forbidden, apply.StatusCode);

        var confirm = await client.SendAsync(Mtls(cert, HttpMethod.Post, "/api/agent/confirm", new ConfirmRequest
        {
            Version = 1,
            Hash = "x",
        }));
        Assert.Equal(HttpStatusCode.Forbidden, confirm.StatusCode);
    }

    [Fact]
    public async Task Перерегистрация_без_доказательства_не_отзывает_живой_сертификат()
    {
        var raw1 = await CreateTokenRawAsync();
        var (first, cert1, hostId) = await EnrollPendingAsync(raw1);
        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            await scope.ServiceProvider.GetRequiredService<HostApprovalService>()
                .ApproveAsync([hostId], "admin", UserRole.Admin);
        }

        var raw2 = await CreateTokenRawAsync();
        var client = AuthTestHelper.CreateClient(_factory);
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var csr = new CertificateRequest("CN=tmp", ecdsa, HashAlgorithmName.SHA256).CreateSigningRequestPem();
        var resp = await client.PostAsJsonAsync("/api/agent/enroll", new EnrollRequest
        {
            Token = raw2,
            MachineId = first.MachineIdHint,
            Hostname = "attacker",
            OsFamily = "Linux",
            OsName = "Linux",
            OsVersion = "6",
            AgentVersion = "0.12.1",
            IpAddresses = ["10.0.0.9"],
            CsrPem = csr,
        }, JsonOptions);
        Assert.True(resp.IsSuccessStatusCode, await resp.Content.ReadAsStringAsync());

        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
            var host = await db.Hosts.Include(h => h.Certificates).FirstAsync(h => h.Id == hostId);
            Assert.Equal(ApprovalState.Approved, host.ApprovalState);
            Assert.Contains(host.Certificates, c => c.RevokedAtUtc is null && !c.IsPendingReplacement);
            Assert.Contains(host.Certificates, c => c.RevokedAtUtc is null && c.IsPendingReplacement);
        }

        var pollOld = await client.SendAsync(Mtls(cert1, HttpMethod.Post, "/api/agent/poll", new PollRequest
        {
            AgentVersion = "0.12.1",
            Hostname = "orig",
            OsVersion = "1",
            IpAddresses = ["10.0.0.1"],
        }));
        Assert.Equal(HttpStatusCode.OK, pollOld.StatusCode);
        var pr = JsonSerializer.Deserialize<PollResponse>(await pollOld.Content.ReadAsStringAsync(), JsonOptions)!;
        Assert.False(pr.AwaitingApproval);
        _ = first;
    }

    [Fact]
    public async Task Перерегистрация_с_mTLS_ротирует_как_обычная()
    {
        var raw1 = await CreateTokenRawAsync();
        var (first, cert1, hostId) = await EnrollPendingAsync(raw1);
        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            await scope.ServiceProvider.GetRequiredService<HostApprovalService>()
                .ApproveAsync([hostId], "admin", UserRole.Admin);
        }

        var raw2 = await CreateTokenRawAsync();
        var client = AuthTestHelper.CreateClient(_factory);
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var csr = new CertificateRequest("CN=tmp", ecdsa, HashAlgorithmName.SHA256).CreateSigningRequestPem();
        var req = new HttpRequestMessage(HttpMethod.Post, "/api/agent/enroll")
        {
            Content = JsonContent.Create(new EnrollRequest
            {
                Token = raw2,
                MachineId = first.MachineIdHint,
                Hostname = "same",
                OsFamily = "Linux",
                OsName = "Linux",
                OsVersion = "6",
                AgentVersion = "0.12.1",
                IpAddresses = ["10.0.0.1"],
                CsrPem = csr,
            }, options: JsonOptions),
        };
        req.Headers.Add(AgentMtlsMiddleware.TestClientCertHeader, Convert.ToBase64String(cert1.Export(X509ContentType.Cert)));
        var resp = await client.SendAsync(req);
        Assert.True(resp.IsSuccessStatusCode, await resp.Content.ReadAsStringAsync());
        var enrollBody = JsonSerializer.Deserialize<EnrollResponse>(await resp.Content.ReadAsStringAsync(), JsonOptions)!;
        using var newPem = X509Certificate2.CreateFromPem(enrollBody.CertificatePem);
        using var newWithKey = newPem.CopyWithPrivateKey(ecdsa);
        var newCert = X509CertificateLoader.LoadPkcs12(
            newWithKey.Export(X509ContentType.Pfx),
            null,
            X509KeyStorageFlags.Exportable | X509KeyStorageFlags.UserKeySet);

        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
            var host = await db.Hosts.Include(h => h.Certificates).FirstAsync(h => h.Id == hostId);
            Assert.Equal(ApprovalState.Approved, host.ApprovalState);
            Assert.DoesNotContain(host.Certificates, c => c.RevokedAtUtc is null && c.IsPendingReplacement);
            var oldThumb = Convert.ToHexString(cert1.GetCertHash(HashAlgorithmName.SHA256));
            var old = host.Certificates.First(c => string.Equals(c.Thumbprint, oldThumb, StringComparison.OrdinalIgnoreCase));
            Assert.Null(old.RevokedAtUtc);
        }

        var pollNew = await client.SendAsync(Mtls(newCert, HttpMethod.Post, "/api/agent/poll", new PollRequest
        {
            AgentVersion = "0.12.1",
            Hostname = "same",
            OsVersion = "6",
            IpAddresses = ["10.0.0.1"],
        }));
        Assert.Equal(HttpStatusCode.OK, pollNew.StatusCode);

        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
            var host = await db.Hosts.Include(h => h.Certificates).FirstAsync(h => h.Id == hostId);
            var oldThumb = Convert.ToHexString(cert1.GetCertHash(HashAlgorithmName.SHA256));
            var old = host.Certificates.First(c => string.Equals(c.Thumbprint, oldThumb, StringComparison.OrdinalIgnoreCase));
            Assert.NotNull(old.RevokedAtUtc);
        }
    }

    [Fact]
    public async Task Rejected_повторно_Pending_живой_сертификат_уже_отозван()
    {
        var raw = await CreateTokenRawAsync();
        var (_, _, hostId) = await EnrollPendingAsync(raw);
        await using var scope = _factory.Services.CreateAsyncScope();
        var approval = scope.ServiceProvider.GetRequiredService<HostApprovalService>();
        await approval.RejectAsync([hostId], "admin", UserRole.Admin);
        var raw2 = await CreateTokenRawAsync();
        var client = AuthTestHelper.CreateClient(_factory);
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var csr = new CertificateRequest("CN=tmp", ecdsa, HashAlgorithmName.SHA256).CreateSigningRequestPem();
        var mid = (await scope.ServiceProvider.GetRequiredService<MkFwDbContext>().Hosts.AsNoTracking()
            .FirstAsync(h => h.Id == hostId)).MachineId;
        var resp = await client.PostAsJsonAsync("/api/agent/enroll", new EnrollRequest
        {
            Token = raw2,
            MachineId = mid,
            Hostname = "again",
            OsFamily = "Linux",
            OsName = "Linux",
            OsVersion = "6",
            AgentVersion = "0.12.1",
            IpAddresses = ["10.0.0.2"],
            CsrPem = csr,
        }, JsonOptions);
        Assert.True(resp.IsSuccessStatusCode);
        var host = await scope.ServiceProvider.GetRequiredService<MkFwDbContext>().Hosts.AsNoTracking()
            .FirstAsync(h => h.Id == hostId);
        Assert.Equal(ApprovalState.Pending, host.ApprovalState);
        Assert.True(host.IsRevoked);
    }

    [Fact]
    public async Task HostApprovalService_ReadOnly_не_принимает()
    {
        var raw = await CreateTokenRawAsync();
        var (_, _, hostId) = await EnrollPendingAsync(raw);
        await using var scope = _factory.Services.CreateAsyncScope();
        var approval = scope.ServiceProvider.GetRequiredService<HostApprovalService>();
        await Assert.ThrowsAsync<PanelAccessException>(() =>
            approval.ApproveAsync([hostId], "admin", UserRole.ReadOnly));
    }

    [Fact]
    public async Task Pending_не_в_картах_группах()
    {
        var raw = await CreateTokenRawAsync();
        var (_, _, hostId) = await EnrollPendingAsync(raw);
        await using var scope = _factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
        var n = await db.Hosts.WhereOpsParticipating().CountAsync(h => h.Id == hostId);
        Assert.Equal(0, n);
        var map = scope.ServiceProvider.GetRequiredService<ConnectionMapService>();
        var graph = await map.BuildAsync(new ConnectionMapQuery(), "admin", UserRole.Admin);
        Assert.DoesNotContain(graph.Nodes, x => x.HostId == hostId);
    }

    [Fact]
    public async Task Скачивание_пакета_ReadOnly_403_и_журнал_только_на_файл()
    {
        await using var scope = _factory.Services.CreateAsyncScope();
        var tokens = scope.ServiceProvider.GetRequiredService<EnrollTokenService>();
        var (entity, _) = await tokens.CreateAsync("admin", UserRole.Admin, "pkg-" + Guid.NewGuid().ToString("N")[..8], null, null);
        await AuthTestHelper.EnsureReadOnlyUserAsync(_factory);
        var client = AuthTestHelper.CreateClient(_factory);
        await AuthTestHelper.LoginAsync(client, "reader", "reader1");
        var resp = await client.GetAsync($"/downloads/agent/enroll/{entity.Id:D}/msi");
        Assert.Equal(HttpStatusCode.Forbidden, resp.StatusCode);

        var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
        var n = await db.AuditEntries.CountAsync(e => e.Action == AuditActions.AgentPackageDownload && e.Target == entity.Id.ToString("D"));
        Assert.Equal(0, n);
    }

    [Fact]
    public async Task Apply_на_Pending_запрещён()
    {
        var raw = await CreateTokenRawAsync();
        var (_, _, hostId) = await EnrollPendingAsync(raw);
        await using var scope = _factory.Services.CreateAsyncScope();
        var apply = scope.ServiceProvider.GetRequiredService<HostApplyService>();
        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            apply.SetModeAsync(hostId, HostMode.MonitorOnly, "admin", UserRole.Admin));
        Assert.Contains("подтвердите", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Миграция_1c_на_копии_со_старыми_строками()
    {
        var path = Path.Combine(Path.GetTempPath(), "mkfw-1c-old-" + Guid.NewGuid().ToString("N") + ".db");
        try
        {
            var opts = new DbContextOptionsBuilder<MkFwDbContext>().UseSqlite($"Data Source={path}").Options;
            var id = Guid.NewGuid();
            var ticks = DateTimeOffset.UtcNow.UtcTicks;
            await using (var db = new MkFwDbContext(opts))
            {
                var migrator = db.GetInfrastructure().GetRequiredService<IMigrator>();
                await migrator.MigrateAsync("20261213095842_RolloutRound2Fixes");
                var n = await db.Database.ExecuteSqlInterpolatedAsync(
                    $"""
                    INSERT INTO hosts (Id, MachineId, Hostname, OsFamily, OsName, OsVersion, IpAddresses, AgentVersion,
                      Mode, ModeInherited, InboundDefault, InboundDefaultInherited, DesiredVersion, AppliedVersion,
                      ApplyStatus, DuplicateSuspected, EnrolledAtUtc, IsRevoked, NetStatsOverride, NetStatsStatus)
                    VALUES ({id.ToString()}, {"old-machine"}, {"old-host"}, {"Linux"}, {"Linux"}, {"1"}, {"[]"}, {"0.11.0"},
                      {"MonitorOnly"}, {0}, {"AsIs"}, {0}, {0L}, {0L}, {"None"}, {0}, {ticks}, {0}, {"Inherit"}, {"Unknown"})
                    """);
                Assert.Equal(1, n);
            }

            await using (var db = new MkFwDbContext(opts))
            {
                await db.GetInfrastructure().GetRequiredService<IMigrator>().MigrateAsync();
                var all = await db.Hosts.AsNoTracking().ToListAsync();
                Assert.NotEmpty(all);
                Assert.All(all, h => Assert.Equal(ApprovalState.Approved, h.ApprovalState));
            }
        }
        finally
        {
            try { File.Delete(path); } catch { /* */ }
        }
    }

    private async Task<string> CreateTokenRawAsync()
    {
        await using var scope = _factory.Services.CreateAsyncScope();
        var tokens = scope.ServiceProvider.GetRequiredService<EnrollTokenService>();
        var (_, raw) = await tokens.CreateAsync("admin", UserRole.Admin, "r2-" + Guid.NewGuid().ToString("N")[..8], null, null);
        return raw;
    }

    private async Task<(EnrollHint Hint, X509Certificate2 Cert, Guid HostId)> EnrollPendingAsync(string raw)
    {
        var machineId = "r2-" + Guid.NewGuid().ToString("N");
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var csr = new CertificateRequest("CN=tmp", ecdsa, HashAlgorithmName.SHA256).CreateSigningRequestPem();
        var client = AuthTestHelper.CreateClient(_factory);
        var resp = await client.PostAsJsonAsync("/api/agent/enroll", new EnrollRequest
        {
            Token = raw,
            MachineId = machineId,
            Hostname = "h-" + machineId[..8],
            OsFamily = "Linux",
            OsName = "Linux",
            OsVersion = "6",
            AgentVersion = "0.12.1",
            IpAddresses = ["10.0.0.2"],
            CsrPem = csr,
        }, JsonOptions);
        var body = await resp.Content.ReadAsStringAsync();
        Assert.True(resp.IsSuccessStatusCode, body);
        var enroll = JsonSerializer.Deserialize<EnrollResponse>(body, JsonOptions)!;
        using var cert = X509Certificate2.CreateFromPem(enroll.CertificatePem);
        using var withKey = cert.CopyWithPrivateKey(ecdsa);
        var loaded = X509CertificateLoader.LoadPkcs12(
            withKey.Export(X509ContentType.Pfx),
            null,
            X509KeyStorageFlags.Exportable | X509KeyStorageFlags.UserKeySet);
        return (new EnrollHint(machineId), loaded, enroll.HostId);
    }

    private sealed record EnrollHint(string MachineIdHint);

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
}
