using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using MkFw.Contracts.Agent;
using MkFw.Server.Agents;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;

namespace MkFw.Tests;

public sealed class Stage1cEnrollTests : IClassFixture<MkFwWebApplicationFactory>
{
    private static readonly JsonSerializerOptions JsonOptions = new() { PropertyNameCaseInsensitive = true };

    private readonly MkFwWebApplicationFactory _factory;

    public Stage1cEnrollTests(MkFwWebApplicationFactory factory) => _factory = factory;

    [Fact]
    public async Task Migration_существующие_хосты_Approved()
    {
        await using var scope = _factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
        if (!await db.Hosts.AnyAsync())
        {
            return;
        }

        Assert.All(await db.Hosts.ToListAsync(), h => Assert.Equal(ApprovalState.Approved, h.ApprovalState));
    }

    [Fact]
    public async Task Новый_хост_Pending_poll_awaiting_состояние_403()
    {
        var raw = await CreateTokenRawAsync();
        var (enroll, cert, _) = await EnrollWithoutApproveAsync(raw, "pending-" + Guid.NewGuid().ToString("N"));
        var client = AuthTestHelper.CreateClient(_factory);
        var pollReq = Mtls(cert, "/api/agent/poll", new PollRequest
        {
            AgentVersion = "0.12.0",
            Hostname = "p",
            OsVersion = "1",
            IpAddresses = ["10.0.0.1"],
        });
        var poll = await client.SendAsync(pollReq);
        Assert.True(poll.IsSuccessStatusCode);
        var pr = JsonSerializer.Deserialize<PollResponse>(await poll.Content.ReadAsStringAsync(), JsonOptions)!;
        Assert.True(pr.AwaitingApproval);

        var stateReq = Mtls(cert, "/api/agent/state", new AgentStateRequest
        {
            Backend = "nft",
            RulesHash = "a",
            PortsHash = "b",
            CollectedAtUtc = DateTimeOffset.UtcNow,
            ListeningPorts = [],
            Firewall = new FirewallPayload { Rules = [] },
        });
        var state = await client.SendAsync(stateReq);
        Assert.Equal(HttpStatusCode.Forbidden, state.StatusCode);
        var json = await state.Content.ReadAsStringAsync();
        Assert.Contains("awaiting_approval", json, StringComparison.OrdinalIgnoreCase);
        _ = enroll;
    }

    private async Task<string> CreateTokenRawAsync()
    {
        await using var scope = _factory.Services.CreateAsyncScope();
        var tokens = scope.ServiceProvider.GetRequiredService<EnrollTokenService>();
        var (_, raw) = await tokens.CreateAsync("admin", UserRole.Admin, "st1c-" + Guid.NewGuid().ToString("N")[..8], null, null);
        return raw;
    }

    private async Task<(EnrollResponse Enroll, X509Certificate2 Cert, string Thumb)> EnrollWithoutApproveAsync(string raw, string machineId)
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var csr = new CertificateRequest("CN=tmp", ecdsa, HashAlgorithmName.SHA256).CreateSigningRequestPem();
        var client = AuthTestHelper.CreateClient(_factory);
        var resp = await client.PostAsJsonAsync("/api/agent/enroll", new EnrollRequest
        {
            Token = raw,
            MachineId = machineId,
            Hostname = "h",
            OsFamily = "Linux",
            OsName = "Linux",
            OsVersion = "6",
            AgentVersion = "0.12.0",
            IpAddresses = ["10.0.0.2"],
            CsrPem = csr,
        }, JsonOptions);
        var enroll = JsonSerializer.Deserialize<EnrollResponse>(await resp.Content.ReadAsStringAsync(), JsonOptions)!;
        using var cert = X509Certificate2.CreateFromPem(enroll.CertificatePem);
        using var withKey = cert.CopyWithPrivateKey(ecdsa);
        var loaded = X509CertificateLoader.LoadPkcs12(
            withKey.Export(X509ContentType.Pfx),
            null,
            X509KeyStorageFlags.Exportable | X509KeyStorageFlags.UserKeySet);
        var thumb = Convert.ToHexString(loaded.GetCertHash(HashAlgorithmName.SHA256));
        return (enroll, loaded, thumb);
    }

    private static HttpRequestMessage Mtls<T>(X509Certificate2 cert, string url, T body)
    {
        var req = new HttpRequestMessage(HttpMethod.Post, url);
        req.Headers.Add(AgentMtlsMiddleware.TestClientCertHeader, Convert.ToBase64String(cert.Export(X509ContentType.Cert)));
        req.Content = JsonContent.Create(body, options: JsonOptions);
        return req;
    }
}