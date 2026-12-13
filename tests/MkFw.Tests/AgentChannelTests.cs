using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using MkFw.Contracts.Agent;
using MkFw.Server.Agents;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;
using MkFw.Server.Settings;
using MkFw.Server.Users;

namespace MkFw.Tests;

public sealed class AgentChannelTests : IClassFixture<MkFwWebApplicationFactory>
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
    };

    private readonly MkFwWebApplicationFactory _factory;

    public AgentChannelTests(MkFwWebApplicationFactory factory) => _factory = factory;

    [Fact]
    public async Task Ca_fingerprint_stable_between_calls()
    {
        var client = AuthTestHelper.CreateClient(_factory);
        var a = await client.GetByteArrayAsync("/api/agent/ca");
        var b = await client.GetByteArrayAsync("/api/agent/ca");
        Assert.Equal(a, b);
        var fp1 = Convert.ToHexString(SHA256.HashData(a)).ToLowerInvariant();
        var fp2 = Convert.ToHexString(SHA256.HashData(b)).ToLowerInvariant();
        Assert.Equal(fp1, fp2);
    }

    [Fact]
    public async Task Enroll_single_token_success_then_reuse_fails()
    {
        var (tokenEntity, raw) = await CreateTokenAsync("t-single-" + Guid.NewGuid().ToString("N")[..6], maxUses: 1);
        var machineId = "mid-" + Guid.NewGuid().ToString("N");
        var (enroll, certPem, key) = await EnrollAsync(raw, machineId);
        Assert.NotEqual(Guid.Empty, enroll.HostId);
        Assert.Contains("BEGIN CERTIFICATE", certPem, StringComparison.Ordinal);

        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
            var token = db.EnrollTokens.Single(t => t.Id == tokenEntity.Id);
            Assert.DoesNotContain(raw, token.TokenHash);
            Assert.Equal(TokenHash.Sha256Hex(raw), token.TokenHash);
            Assert.Equal(64, token.TokenHash.Length);
        }

        key.Dispose();

        var client = AuthTestHelper.CreateClient(_factory);
        using var ecdsa2 = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var csr2 = new CertificateRequest("CN=tmp", ecdsa2, HashAlgorithmName.SHA256).CreateSigningRequestPem();
        var again = await client.PostAsJsonAsync("/api/agent/enroll", new EnrollRequest
        {
            Token = raw,
            MachineId = "mid-other-" + Guid.NewGuid().ToString("N"),
            Hostname = "h2",
            OsFamily = "Linux",
            OsName = "Linux",
            OsVersion = "1",
            AgentVersion = "0.2.0",
            IpAddresses = ["10.0.0.5"],
            CsrPem = csr2,
        }, JsonOptions);
        Assert.Equal(HttpStatusCode.Forbidden, again.StatusCode);
    }

    [Fact]
    public async Task Enroll_group_token_up_to_limit_then_fail()
    {
        var (_, raw) = await CreateTokenAsync( "t-group-" + Guid.NewGuid().ToString("N")[..6], maxUses: 2, days: 3);
        for (var i = 0; i < 2; i++)
        {
            var (enroll, _, key) = await EnrollAsync(raw, "gmid-" + i + "-" + Guid.NewGuid().ToString("N"));
            Assert.NotEqual(Guid.Empty, enroll.HostId);
            key.Dispose();
        }

        var client = AuthTestHelper.CreateClient(_factory);
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var csr = new CertificateRequest("CN=tmp", ecdsa, HashAlgorithmName.SHA256).CreateSigningRequestPem();
        var resp = await client.PostAsJsonAsync("/api/agent/enroll", new EnrollRequest
        {
            Token = raw,
            MachineId = "gmid-overflow-" + Guid.NewGuid().ToString("N"),
            Hostname = "overflow",
            OsFamily = "Linux",
            OsName = "Linux",
            OsVersion = "1",
            AgentVersion = "0.2.0",
            IpAddresses = [],
            CsrPem = csr,
        }, JsonOptions);
        Assert.Equal(HttpStatusCode.Forbidden, resp.StatusCode);
    }

    [Fact]
    public async Task Enroll_expired_token_fails()
    {
        await using var scope = _factory.Services.CreateAsyncScope();
        var tokens = scope.ServiceProvider.GetRequiredService<EnrollTokenService>();
        var (entity, raw) = await tokens.CreateAsync("admin", UserRole.Admin, "expired-" + Guid.NewGuid().ToString("N")[..6], null, null);
        entity.ExpiresAtUtc = DateTimeOffset.UtcNow.AddMinutes(-5);
        await scope.ServiceProvider.GetRequiredService<MkFwDbContext>().SaveChangesAsync();

        var client = AuthTestHelper.CreateClient(_factory);
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var csr = new CertificateRequest("CN=tmp", ecdsa, HashAlgorithmName.SHA256).CreateSigningRequestPem();
        var resp = await client.PostAsJsonAsync("/api/agent/enroll", new EnrollRequest
        {
            Token = raw,
            MachineId = "exp-" + Guid.NewGuid().ToString("N"),
            Hostname = "exp",
            OsFamily = "Windows",
            OsName = "Windows",
            OsVersion = "10",
            AgentVersion = "0.2.0",
            IpAddresses = [],
            CsrPem = csr,
        }, JsonOptions);
        Assert.Equal(HttpStatusCode.Forbidden, resp.StatusCode);
    }

    [Fact]
    public async Task Same_machine_id_reenroll_same_host_revokes_old_cert()
    {
        var (_, raw1) = await CreateTokenAsync( "re1-" + Guid.NewGuid().ToString("N")[..6]);
        var machineId = "same-" + Guid.NewGuid().ToString("N");
        var (first, cert1Pem, key1) = await EnrollAsync(raw1, machineId);
        var thumb1 = ThumbFromPem(cert1Pem);
        key1.Dispose();

        var (_, raw2) = await CreateTokenAsync( "re2-" + Guid.NewGuid().ToString("N")[..6]);
        var (second, cert2Pem, key2) = await EnrollAsync(raw2, machineId);
        Assert.Equal(first.HostId, second.HostId);
        var thumb2 = ThumbFromPem(cert2Pem);
        Assert.NotEqual(thumb1, thumb2);
        key2.Dispose();

        await using var scope = _factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
        var old = db.AgentCertificates.Single(c => c.Thumbprint == thumb1);
        Assert.NotNull(old.RevokedAtUtc);
        var neu = db.AgentCertificates.Single(c => c.Thumbprint == thumb2);
        Assert.Null(neu.RevokedAtUtc);
    }

    [Fact]
    public async Task Poll_requires_valid_cert_revoked_fails_immediately()
    {
        var client = AuthTestHelper.CreateClient(_factory);

        var noCert = await client.PostAsJsonAsync("/api/agent/poll", new PollRequest
        {
            AgentVersion = "0.2.0",
            Hostname = "x",
            OsVersion = "1",
            IpAddresses = [],
        }, JsonOptions);
        Assert.Equal(HttpStatusCode.Unauthorized, noCert.StatusCode);

        using var foreign = CreateSelfSignedForeign();
        using var foreignReq = new HttpRequestMessage(HttpMethod.Post, "/api/agent/poll");
        foreignReq.Headers.Add(AgentMtlsMiddleware.TestClientCertHeader, Convert.ToBase64String(foreign.Export(X509ContentType.Cert)));
        foreignReq.Content = JsonContent.Create(new PollRequest
        {
            AgentVersion = "0.2.0",
            Hostname = "x",
            OsVersion = "1",
            IpAddresses = [],
        }, options: JsonOptions);
        var foreignResp = await client.SendAsync(foreignReq);
        Assert.Equal(HttpStatusCode.Unauthorized, foreignResp.StatusCode);

        var (_, raw) = await CreateTokenAsync( "poll-" + Guid.NewGuid().ToString("N")[..6]);
        var (enroll, certPem, key) = await EnrollAsync(raw, "poll-mid-" + Guid.NewGuid().ToString("N"));
        using var agentCert = LoadFromPem(certPem, key);

        await AuthTestHelper.SetSettingAsync(_factory, SettingRegistry.AgentPollIntervalSecondsKey, "120");

        using (var okReq = new HttpRequestMessage(HttpMethod.Post, "/api/agent/poll"))
        {
            okReq.Headers.Add(AgentMtlsMiddleware.TestClientCertHeader, Convert.ToBase64String(agentCert.Export(X509ContentType.Cert)));
            okReq.Content = JsonContent.Create(new PollRequest
            {
                AgentVersion = "0.2.0",
                Hostname = "poll-host",
                OsVersion = "1",
                IpAddresses = ["10.0.0.5"],
            }, options: JsonOptions);
            var ok = await client.SendAsync(okReq);
            Assert.Equal(HttpStatusCode.OK, ok.StatusCode);
            var poll = await ok.Content.ReadFromJsonAsync<PollResponse>(JsonOptions);
            Assert.NotNull(poll);
            Assert.Equal(120, poll.PollIntervalSeconds);
            Assert.Equal("MonitorOnly", poll.Mode);
        }

        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var hosts = scope.ServiceProvider.GetRequiredService<HostAdminService>();
            await hosts.RevokeAsync(enroll.HostId, "admin", UserRole.Admin);
        }

        using (var revokedReq = new HttpRequestMessage(HttpMethod.Post, "/api/agent/poll"))
        {
            revokedReq.Headers.Add(AgentMtlsMiddleware.TestClientCertHeader, Convert.ToBase64String(agentCert.Export(X509ContentType.Cert)));
            revokedReq.Content = JsonContent.Create(new PollRequest
            {
                AgentVersion = "0.2.0",
                Hostname = "poll-host",
                OsVersion = "1",
                IpAddresses = [],
            }, options: JsonOptions);
            var revoked = await client.SendAsync(revokedReq);
            Assert.Equal(HttpStatusCode.Forbidden, revoked.StatusCode);
        }

        key.Dispose();
    }

    [Fact]
    public async Task Concurrent_limit_returns_503()
    {
        await AuthTestHelper.SetSettingAsync(_factory, SettingRegistry.AgentMaxConcurrentRequestsKey, "50");
        var gate = _factory.Services.GetRequiredService<AgentConcurrencyGate>();
        for (var i = 0; i < 50; i++)
        {
            Assert.True(gate.TryEnter(50));
        }

        try
        {
            var client = AuthTestHelper.CreateClient(_factory);
            // анонимный запрос идёт в свой счётчик — полный счётчик агентов его не блокирует (аудит 1b, H4)
            var anon = await client.GetAsync("/api/agent/ca");
            Assert.Equal(HttpStatusCode.OK, anon.StatusCode);

            // запрос с действующим сертификатом агента — 503 + Retry-After
            var (_, raw) = await CreateTokenAsync( "c503-" + Guid.NewGuid().ToString("N")[..6]);
            var (_, certPem, key) = await EnrollAsync(raw, "c503-mid-" + Guid.NewGuid().ToString("N"));
            using var agentCert = LoadFromPem(certPem, key);
            using var req = new HttpRequestMessage(HttpMethod.Post, "/api/agent/poll");
            req.Headers.Add(AgentMtlsMiddleware.TestClientCertHeader, Convert.ToBase64String(agentCert.Export(X509ContentType.Cert)));
            req.Content = JsonContent.Create(new PollRequest { AgentVersion = "0.2.0", Hostname = "c503", OsVersion = "1", IpAddresses = [] }, options: JsonOptions);
            var resp = await client.SendAsync(req);
            Assert.Equal(HttpStatusCode.ServiceUnavailable, resp.StatusCode);
            Assert.True(resp.Headers.Contains("Retry-After"));
            key.Dispose();
        }
        finally
        {
            for (var i = 0; i < 50; i++)
            {
                gate.Exit();
            }

            await AuthTestHelper.SetSettingAsync(
                _factory,
                SettingRegistry.AgentMaxConcurrentRequestsKey,
                SettingRegistry.AgentMaxConcurrentRequestsDefault.ToString());
        }
    }

    [Fact]
    public async Task ReadOnly_cannot_create_token_or_revoke_host()
    {
        await AuthTestHelper.EnsureReadOnlyUserAsync(_factory);
        await using var scope = _factory.Services.CreateAsyncScope();
        var tokens = scope.ServiceProvider.GetRequiredService<EnrollTokenService>();
        await Assert.ThrowsAsync<PanelAccessException>(() =>
            tokens.CreateAsync("reader", UserRole.ReadOnly, "nope", null, null));

        var (adminToken, raw) = await CreateTokenAsync( "ro-host-" + Guid.NewGuid().ToString("N")[..6]);
        _ = adminToken;
        var (enroll, _, key) = await EnrollAsync(raw, "ro-mid-" + Guid.NewGuid().ToString("N"));
        key.Dispose();

        var hosts = scope.ServiceProvider.GetRequiredService<HostAdminService>();
        await Assert.ThrowsAsync<PanelAccessException>(() =>
            hosts.RevokeAsync(enroll.HostId, "reader", UserRole.ReadOnly));
    }

    [Fact]
    public async Task Single_token_parallel_enrolls_only_one_succeeds()
    {
        var (_, raw) = await CreateTokenAsync("race-" + Guid.NewGuid().ToString("N")[..6], maxUses: 1);
        var tasks = Enumerable.Range(0, 8).Select(async i =>
        {
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var csr = new CertificateRequest("CN=tmp", key, HashAlgorithmName.SHA256).CreateSigningRequestPem();
            var mid = "race-mid-" + i + "-" + Guid.NewGuid().ToString("N");
            var resp = await AuthTestHelper.CreateClient(_factory).PostAsJsonAsync("/api/agent/enroll", new EnrollRequest
            {
                Token = raw,
                MachineId = mid,
                Hostname = "race-" + i,
                OsFamily = "Linux",
                OsName = "Linux",
                OsVersion = "6.1",
                AgentVersion = "0.2.0",
                IpAddresses = ["10.0.0.5"],
                CsrPem = csr,
            }, JsonOptions);
            return (resp.IsSuccessStatusCode, mid);
        }).ToList();
        var results = await Task.WhenAll(tasks);

        Assert.Equal(1, results.Count(r => r.IsSuccessStatusCode));
        await using var scope = _factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<MkFw.Server.Data.MkFwDbContext>();
        var mids = results.Select(r => r.mid).ToList();
        Assert.Equal(1, db.Hosts.Count(h => mids.Contains(h.MachineId)));
    }

    private async Task<(EnrollToken Entity, string Raw)> CreateTokenAsync(
        string name,
        int? maxUses = null,
        int? days = null)
    {
        await using var scope = _factory.Services.CreateAsyncScope();
        var tokens = scope.ServiceProvider.GetRequiredService<EnrollTokenService>();
        return await tokens.CreateAsync("admin", UserRole.Admin, name, maxUses, days);
    }

    private async Task<(EnrollResponse Enroll, string CertPem, ECDsa Key)> EnrollAsync(string rawToken, string machineId)
    {
        var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var csr = new CertificateRequest("CN=tmp", key, HashAlgorithmName.SHA256).CreateSigningRequestPem();
        var client = AuthTestHelper.CreateClient(_factory);
        var resp = await client.PostAsJsonAsync("/api/agent/enroll", new EnrollRequest
        {
            Token = rawToken,
            MachineId = machineId,
            Hostname = "host-" + machineId[..8],
            OsFamily = "Linux",
            OsName = "Linux",
            OsVersion = "6.1",
            AgentVersion = "0.2.0",
            IpAddresses = ["10.0.0.5"],
            CsrPem = csr,
        }, JsonOptions);
        var body = await resp.Content.ReadAsStringAsync();
        Assert.True(resp.IsSuccessStatusCode, body);
        var enroll = JsonSerializer.Deserialize<EnrollResponse>(body, JsonOptions)
            ?? throw new InvalidOperationException("null enroll");
        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var approval = scope.ServiceProvider.GetRequiredService<HostApprovalService>();
            await approval.ApproveAsync([enroll.HostId], "admin", UserRole.Admin);
        }

        return (enroll, enroll.CertificatePem, key);
    }

    private static string ThumbFromPem(string pem)
    {
        using var cert = X509Certificate2.CreateFromPem(pem);
        return Convert.ToHexString(cert.GetCertHash(HashAlgorithmName.SHA256)).ToUpperInvariant();
    }

    private static X509Certificate2 LoadFromPem(string certPem, ECDsa key)
    {
        using var cert = X509Certificate2.CreateFromPem(certPem);
        using var withKey = cert.CopyWithPrivateKey(key);
        return X509CertificateLoader.LoadPkcs12(
            withKey.Export(X509ContentType.Pfx),
            null,
            X509KeyStorageFlags.Exportable | X509KeyStorageFlags.UserKeySet);
    }

    private static X509Certificate2 CreateSelfSignedForeign()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var req = new CertificateRequest("CN=foreign", ecdsa, HashAlgorithmName.SHA256);
        req.CertificateExtensions.Add(
            new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.2")], true));
        using var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
        return X509CertificateLoader.LoadPkcs12(
            cert.Export(X509ContentType.Pfx),
            null,
            X509KeyStorageFlags.Exportable | X509KeyStorageFlags.UserKeySet);
    }
}
