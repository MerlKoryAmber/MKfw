using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using MkFw.Contracts.Agent;
using MkFw.Server.Agents;
using MkFw.Server.Agents.Monitoring;
using MkFw.Server.Audit;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;
using MkFw.Server.Settings;
using MkFw.Server.Users;

namespace MkFw.Tests;

public sealed class MonitoringServerTests : IClassFixture<MkFwWebApplicationFactory>
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
    };

    private readonly MkFwWebApplicationFactory _factory;

    public MonitoringServerTests(MkFwWebApplicationFactory factory) => _factory = factory;

    [Fact]
    public async Task State_first_snapshot_audits_received_same_hash_no_change()
    {
        var (cert, hostId, key) = await EnrollAsync();
        var client = AuthTestHelper.CreateClient(_factory);
        var body = SampleState("r1");

        using (var req = Mtls(cert, "/api/agent/state", body))
        {
            var resp = await client.SendAsync(req);
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        }

        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
            Assert.Contains(db.AuditEntries, e => e.Action == AuditActions.HostRulesReceived && e.Target == hostId.ToString("D"));
            Assert.Equal(1, db.AuditEntries.Count(e => e.Action == AuditActions.HostRulesReceived && e.Target == hostId.ToString("D")));
        }

        using (var req = Mtls(cert, "/api/agent/state", body))
        {
            var resp = await client.SendAsync(req);
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        }

        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
            Assert.DoesNotContain(db.AuditEntries, e => e.Action == AuditActions.HostRulesChanged && e.Target == hostId.ToString("D"));
            Assert.Equal(1, db.AuditEntries.Count(e => e.Action == AuditActions.HostRulesReceived && e.Target == hostId.ToString("D")));
        }

        key.Dispose();
        cert.Dispose();
    }

    [Fact]
    public async Task State_change_audits_added_removed()
    {
        var (cert, hostId, key) = await EnrollAsync();
        var client = AuthTestHelper.CreateClient(_factory);

        using (var req = Mtls(cert, "/api/agent/state", SampleState("old")))
        {
            Assert.Equal(HttpStatusCode.OK, (await client.SendAsync(req)).StatusCode);
        }

        using (var req = Mtls(cert, "/api/agent/state", SampleState("new")))
        {
            Assert.Equal(HttpStatusCode.OK, (await client.SendAsync(req)).StatusCode);
        }

        await using var scope = _factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
        var changed = db.AuditEntries.Single(e => e.Action == AuditActions.HostRulesChanged && e.Target == hostId.ToString("D"));
        Assert.Contains("добавлено", changed.After, StringComparison.Ordinal);
        Assert.Contains("удалено", changed.After, StringComparison.Ordinal);
        key.Dispose();
        cert.Dispose();
    }

    [Fact]
    public async Task State_over_4mb_returns_413()
    {
        var (cert, _, key) = await EnrollAsync();
        var client = AuthTestHelper.CreateClient(_factory);
        var huge = new string('x', HostStateService.MaxBodyBytes + 1000);
        var body = new AgentStateRequest
        {
            Backend = "raw",
            Firewall = new FirewallPayload { RawText = huge, Rules = [] },
            ListeningPorts = [],
            CollectedAtUtc = DateTimeOffset.UtcNow,
        };
        using var req = Mtls(cert, "/api/agent/state", body);
        var resp = await client.SendAsync(req);
        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, resp.StatusCode);
        key.Dispose();
        cert.Dispose();
    }

    [Fact]
    public async Task Netstats_upsert_sums_and_truncates_process()
    {
        var (cert, hostId, key) = await EnrollAsync();
        var client = AuthTestHelper.CreateClient(_factory);
        var longProc = new string('p', 600);
        var batch = new NetStatsBatchRequest
        {
            Connections =
            [
                new NetConnectionDto
                {
                    Direction = "Outbound",
                    Protocol = "TCP",
                    LocalPort = 1234,
                    RemoteAddress = "10.0.0.5",
                    RemotePort = 443,
                    Process = longProc,
                    ConnCount = 2,
                    FirstSeenUtc = DateTimeOffset.UtcNow.AddMinutes(-5),
                    LastSeenUtc = DateTimeOffset.UtcNow.AddMinutes(-1),
                },
            ],
            CollectorStatus = "working",
        };
        using (var req = Mtls(cert, "/api/agent/netstats", batch))
        {
            Assert.Equal(HttpStatusCode.OK, (await client.SendAsync(req)).StatusCode);
        }

        batch = new NetStatsBatchRequest
        {
            Connections =
            [
                new NetConnectionDto
                {
                    Direction = "Outbound",
                    Protocol = "TCP",
                    LocalPort = 1234,
                    RemoteAddress = "10.0.0.5",
                    RemotePort = 443,
                    Process = longProc,
                    ConnCount = 3,
                    FirstSeenUtc = DateTimeOffset.UtcNow.AddMinutes(-10),
                    LastSeenUtc = DateTimeOffset.UtcNow,
                },
            ],
        };
        using (var req = Mtls(cert, "/api/agent/netstats", batch))
        {
            Assert.Equal(HttpStatusCode.OK, (await client.SendAsync(req)).StatusCode);
        }

        await using var scope = _factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
        var row = Assert.Single(db.NetConnections.Where(c => c.HostId == hostId));
        Assert.Equal(5, row.ConnCount);
        Assert.Equal(512, row.Process!.Length);
        key.Dispose();
        cert.Dispose();
    }

    [Fact]
    public async Task Netstats_without_cert_401()
    {
        var client = AuthTestHelper.CreateClient(_factory);
        var resp = await client.PostAsJsonAsync("/api/agent/netstats", new NetStatsBatchRequest { Connections = [] }, JsonOptions);
        Assert.Equal(HttpStatusCode.Unauthorized, resp.StatusCode);
    }

    [Fact]
    public async Task Poll_netstats_disabled_global_and_host()
    {
        var (cert, hostId, key) = await EnrollAsync();
        var client = AuthTestHelper.CreateClient(_factory);

        await AuthTestHelper.SetSettingAsync(_factory, SettingRegistry.NetStatsEnabledKey, "false");
        var pollOff = await PollAsync(client, cert);
        Assert.False(pollOff.NetStatsEnabled);

        await AuthTestHelper.SetSettingAsync(_factory, SettingRegistry.NetStatsEnabledKey, "true");
        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var ns = scope.ServiceProvider.GetRequiredService<NetStatsService>();
            await ns.SetOverrideAsync(hostId, NetStatsOverride.Disabled, "admin", UserRole.Admin);
        }

        var pollHostOff = await PollAsync(client, cert);
        Assert.False(pollHostOff.NetStatsEnabled);

        await AuthTestHelper.SetSettingAsync(
            _factory,
            SettingRegistry.NetStatsEnabledKey,
            SettingRegistry.NetStatsEnabledDefault.ToString().ToLowerInvariant());
        key.Dispose();
        cert.Dispose();
    }

    [Fact]
    public async Task Netstats_purge_by_retention()
    {
        var (cert, hostId, key) = await EnrollAsync();
        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
            db.NetConnections.Add(new NetConnection
            {
                HostId = hostId,
                Direction = "Outbound",
                Protocol = "TCP",
                LocalPort = 0,
                RemoteAddress = "10.0.0.5",
                RemotePort = 80,
                Process = "old",
                ConnCount = 1,
                FirstSeenUtc = DateTimeOffset.UtcNow.AddDays(-100),
                LastSeenUtc = DateTimeOffset.UtcNow.AddDays(-40),
            });
            db.NetConnections.Add(new NetConnection
            {
                HostId = hostId,
                Direction = "Outbound",
                Protocol = "TCP",
                LocalPort = 0,
                RemoteAddress = "10.0.0.5",
                RemotePort = 443,
                Process = "fresh",
                ConnCount = 1,
                FirstSeenUtc = DateTimeOffset.UtcNow.AddDays(-1),
                LastSeenUtc = DateTimeOffset.UtcNow,
            });
            await db.SaveChangesAsync();
        }

        await AuthTestHelper.SetSettingAsync(_factory, SettingRegistry.NetStatsRetentionDaysKey, "30");
        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var ns = scope.ServiceProvider.GetRequiredService<NetStatsService>();
            var deleted = await ns.PurgeExpiredAsync();
            Assert.Equal(1, deleted);
        }

        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
            Assert.Single(db.NetConnections.Where(c => c.HostId == hostId));
            Assert.Equal("fresh", db.NetConnections.Single(c => c.HostId == hostId).Process);
        }

        key.Dispose();
        cert.Dispose();
    }

    [Fact]
    public async Task ReadOnly_cannot_set_host_netstats_override()
    {
        await AuthTestHelper.EnsureReadOnlyUserAsync(_factory);
        var (_, hostId, key) = await EnrollAsync();
        await using var scope = _factory.Services.CreateAsyncScope();
        var ns = scope.ServiceProvider.GetRequiredService<NetStatsService>();
        await Assert.ThrowsAsync<PanelAccessException>(() =>
            ns.SetOverrideAsync(hostId, NetStatsOverride.Disabled, "reader", UserRole.ReadOnly));
        key.Dispose();
    }

    [Fact]
    public async Task Like_finds_process_with_underscore()
    {
        var (cert, hostId, key) = await EnrollAsync();
        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
            db.NetConnections.Add(new NetConnection
            {
                HostId = hostId,
                Direction = "Outbound",
                Protocol = "TCP",
                LocalPort = 0,
                RemoteAddress = "10.0.0.5",
                RemotePort = 443,
                Process = "my_app.exe",
                ConnCount = 1,
                FirstSeenUtc = DateTimeOffset.UtcNow,
                LastSeenUtc = DateTimeOffset.UtcNow,
            });
            await db.SaveChangesAsync();
        }

        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var ns = scope.ServiceProvider.GetRequiredService<NetStatsService>();
            var page = await ns.QueryAsync(new NetConnectionsQuery(
                hostId, null, null, null, "my_app", null, null, null, true, 1));
            Assert.Contains(page.Items, i => i.Process == "my_app.exe");
        }

        key.Dispose();
        cert.Dispose();
    }

    [Fact]
    public async Task State_enabled_change_audits_changed()
    {
        var (cert, hostId, key) = await EnrollAsync();
        var client = AuthTestHelper.CreateClient(_factory);
        var first = SampleState("r1");
        using (var req = Mtls(cert, "/api/agent/state", first))
        {
            Assert.Equal(HttpStatusCode.OK, (await client.SendAsync(req)).StatusCode);
        }

        var second = new AgentStateRequest
        {
            Backend = first.Backend,
            Firewall = new FirewallPayload
            {
                Rules =
                [
                    new FirewallRuleDto
                    {
                        Name = "r1",
                        Direction = "In",
                        Action = "Allow",
                        Protocol = "TCP",
                        LocalPorts = "22",
                        Enabled = false,
                        Source = "Local",
                    },
                ],
            },
            ListeningPorts = first.ListeningPorts,
            CollectedAtUtc = DateTimeOffset.UtcNow,
        };
        using (var req = Mtls(cert, "/api/agent/state", second))
        {
            Assert.Equal(HttpStatusCode.OK, (await client.SendAsync(req)).StatusCode);
        }

        await using var scope = _factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
        var changed = db.AuditEntries.Single(e => e.Action == AuditActions.HostRulesChanged && e.Target == hostId.ToString("D"));
        Assert.Contains("изменено", changed.After, StringComparison.Ordinal);
        key.Dispose();
        cert.Dispose();
    }

    [Fact]
    public async Task Netstats_outbound_same_remote_merges_without_local_port()
    {
        var (cert, hostId, key) = await EnrollAsync();
        var client = AuthTestHelper.CreateClient(_factory);
        var batch = new NetStatsBatchRequest
        {
            Connections =
            [
                new NetConnectionDto
                {
                    Direction = "Outbound", Protocol = "TCP", LocalPort = 50001,
                    RemoteAddress = "10.0.0.5", RemotePort = 443, Process = "dnf",
                    ConnCount = 1, FirstSeenUtc = DateTimeOffset.UtcNow, LastSeenUtc = DateTimeOffset.UtcNow,
                },
                new NetConnectionDto
                {
                    Direction = "Outbound", Protocol = "TCP", LocalPort = 50002,
                    RemoteAddress = "10.0.0.5", RemotePort = 443, Process = "dnf",
                    ConnCount = 3, FirstSeenUtc = DateTimeOffset.UtcNow, LastSeenUtc = DateTimeOffset.UtcNow,
                },
            ],
            CollectorStatus = "working",
        };
        using var req = Mtls(cert, "/api/agent/netstats", batch);
        Assert.Equal(HttpStatusCode.OK, (await client.SendAsync(req)).StatusCode);

        await using var scope = _factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
        var row = Assert.Single(db.NetConnections.Where(c => c.HostId == hostId));
        Assert.Equal(0, row.LocalPort);
        Assert.Equal(4, row.ConnCount);
        key.Dispose();
        cert.Dispose();
    }

    private async Task<(X509Certificate2 Cert, Guid HostId, ECDsa Key)> EnrollAsync()
    {
        await using var scope = _factory.Services.CreateAsyncScope();
        var tokens = scope.ServiceProvider.GetRequiredService<EnrollTokenService>();
        var (_, raw) = await tokens.CreateAsync(
            "admin", UserRole.Admin, "mon-" + Guid.NewGuid().ToString("N")[..6], null, null);

        var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var csr = new CertificateRequest("CN=tmp", key, HashAlgorithmName.SHA256).CreateSigningRequestPem();
        var client = AuthTestHelper.CreateClient(_factory);
        var resp = await client.PostAsJsonAsync("/api/agent/enroll", new EnrollRequest
        {
            Token = raw,
            MachineId = "mon-mid-" + Guid.NewGuid().ToString("N"),
            Hostname = "mon-host",
            OsFamily = "Linux",
            OsName = "Linux",
            OsVersion = "6.1",
            AgentVersion = "0.4.0",
            IpAddresses = ["10.0.0.5"],
            CsrPem = csr,
        }, JsonOptions);
        var body = await resp.Content.ReadAsStringAsync();
        Assert.True(resp.IsSuccessStatusCode, body);
        var enroll = JsonSerializer.Deserialize<EnrollResponse>(body, JsonOptions)!;
        var approval = scope.ServiceProvider.GetRequiredService<HostApprovalService>();
        await approval.ApproveAsync([enroll.HostId], "admin", UserRole.Admin);
        using var cert = X509Certificate2.CreateFromPem(enroll.CertificatePem);
        using var withKey = cert.CopyWithPrivateKey(key);
        var loaded = X509CertificateLoader.LoadPkcs12(
            withKey.Export(X509ContentType.Pfx),
            null,
            X509KeyStorageFlags.Exportable | X509KeyStorageFlags.UserKeySet);
        return (loaded, enroll.HostId, key);
    }

    private static async Task<PollResponse> PollAsync(HttpClient client, X509Certificate2 cert)
    {
        using var req = Mtls(cert, "/api/agent/poll", new PollRequest
        {
            AgentVersion = "0.4.0",
            Hostname = "mon-host",
            OsVersion = "6.1",
            IpAddresses = ["10.0.0.5"],
        });
        var resp = await client.SendAsync(req);
        resp.EnsureSuccessStatusCode();
        return (await resp.Content.ReadFromJsonAsync<PollResponse>(JsonOptions))!;
    }

    private static HttpRequestMessage Mtls<T>(X509Certificate2 cert, string url, T body)
    {
        var req = new HttpRequestMessage(HttpMethod.Post, url);
        req.Headers.Add(AgentMtlsMiddleware.TestClientCertHeader, Convert.ToBase64String(cert.Export(X509ContentType.Cert)));
        req.Content = JsonContent.Create(body, options: JsonOptions);
        return req;
    }

    private static AgentStateRequest SampleState(string ruleName) => new()
    {
        Backend = "firewalld",
        Firewall = new FirewallPayload
        {
            Rules =
            [
                new FirewallRuleDto
                {
                    Name = ruleName,
                    Direction = "In",
                    Action = "Allow",
                    Protocol = "TCP",
                    LocalPorts = "22",
                    Enabled = true,
                    Source = "Local",
                },
            ],
        },
        ListeningPorts =
        [
            new ListeningPortDto { Protocol = "TCP", Address = "0.0.0.0", Port = 22, ProcessName = "sshd" },
        ],
        CollectedAtUtc = DateTimeOffset.UtcNow,
    };
}
