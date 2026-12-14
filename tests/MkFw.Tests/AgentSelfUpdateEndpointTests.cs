using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using MkFw.Agent.Update;
using MkFw.Contracts.Agent;
using MkFw.Server.Agents;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;
using MkFw.Server.Users;

namespace MkFw.Tests;

/// <summary>Сервер самообновления: раздача пакетов, poll с AgentUpdate, приём update-result (ТЗ §7).</summary>
public sealed class AgentSelfUpdateEndpointTests : IClassFixture<MkFwWebApplicationFactory>, IDisposable
{
    // Версии, которых нет в реальных релизах: тесты делят каталог agents/packages с другими.
    private const string TargetVersion = "98.7.6";
    private const string RollbackVersion = "98.7.5";
    private const string UnknownVersion = "98.7.4";

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
    };

    private readonly MkFwWebApplicationFactory _factory;
    private readonly List<string> _createdFiles = [];
    // фиксированные байты: сервис пакетов кэширует sha/размер между тестами класса (одна фабрика)
    private static readonly byte[] TargetBytes = SHA512.HashData("su-target"u8.ToArray()).Concat(new byte[4096]).ToArray();
    private static readonly byte[] RollbackBytes = SHA512.HashData("su-rollback"u8.ToArray()).Concat(new byte[2048 + 5]).ToArray();

    public AgentSelfUpdateEndpointTests(MkFwWebApplicationFactory factory)
    {
        _factory = factory;
        var root = AgentInstallScripts.PackagesRoot();
        Directory.CreateDirectory(root);
        Place(root, AgentInstallScripts.RpmFileName(TargetVersion), TargetBytes);
        Place(root, AgentInstallScripts.RpmFileName(RollbackVersion), RollbackBytes);
        Place(root, AgentInstallScripts.MsiFileName(TargetVersion), TargetBytes);
    }

    public void Dispose()
    {
        foreach (var f in _createdFiles)
        {
            try
            {
                File.Delete(f);
            }
            catch (IOException)
            {
                // best-effort
            }
        }
    }

    // ───────── 2. GET /api/agent/update/{version}/{format} ─────────

    [Fact]
    public async Task Принятый_хост_получает_пакет_с_Content_Length()
    {
        using var agent = await EnrollAsync(approve: true);
        var resp = await GetPackageAsync(agent.Cert, TargetVersion, "rpm");
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        Assert.Equal(TargetBytes.Length, resp.Content.Headers.ContentLength);
        Assert.Equal(TargetBytes, await resp.Content.ReadAsByteArrayAsync());

        var msi = await GetPackageAsync(agent.Cert, TargetVersion, "msi");
        Assert.Equal(HttpStatusCode.OK, msi.StatusCode);
        Assert.Equal(TargetBytes.Length, msi.Content.Headers.ContentLength);
    }

    [Fact]
    public async Task Без_сертификата_401()
    {
        var resp = await AuthTestHelper.CreateClient(_factory)
            .GetAsync($"/api/agent/update/{TargetVersion}/rpm");
        Assert.Equal(HttpStatusCode.Unauthorized, resp.StatusCode);
    }

    [Fact]
    public async Task Неподтверждённый_хост_403()
    {
        using var agent = await EnrollAsync(approve: false);
        var resp = await GetPackageAsync(agent.Cert, TargetVersion, "rpm");
        Assert.Equal(HttpStatusCode.Forbidden, resp.StatusCode);
    }

    [Fact]
    public async Task Отозванный_хост_403()
    {
        using var agent = await EnrollAsync(approve: true);
        Assert.Equal(HttpStatusCode.OK, (await GetPackageAsync(agent.Cert, TargetVersion, "rpm")).StatusCode);

        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            await scope.ServiceProvider.GetRequiredService<HostAdminService>()
                .RevokeAsync(agent.HostId, "admin", UserRole.Admin);
        }

        Assert.Equal(HttpStatusCode.Forbidden, (await GetPackageAsync(agent.Cert, TargetVersion, "rpm")).StatusCode);
    }

    [Theory]
    [InlineData("..%2F..%2FMkFw.Server.dll", "rpm")]
    [InlineData("..%5C..%5Cwindows", "msi")]
    [InlineData("98.7.6%2F..%2F..", "rpm")]
    [InlineData("98.7", "rpm")]
    [InlineData("98.7.6.1", "rpm")]
    [InlineData("v98.7.6", "rpm")]
    [InlineData("98.7.6", "exe")]
    [InlineData("98.7.6", "RPM")]
    [InlineData("98.7.6", "..%2Frpm")]
    [InlineData("98.7.6", "rpm.sha256")]
    public async Task Traversal_и_плохая_версия_или_формат_404(string version, string format)
    {
        using var agent = await EnrollAsync(approve: true);
        var resp = await GetPackageAsync(agent.Cert, version, format);
        Assert.Equal(HttpStatusCode.NotFound, resp.StatusCode);
    }

    [Fact]
    public async Task Неизвестная_версия_и_формат_без_пакета_404()
    {
        using var agent = await EnrollAsync(approve: true);
        Assert.Equal(HttpStatusCode.NotFound, (await GetPackageAsync(agent.Cert, UnknownVersion, "rpm")).StatusCode);
        // версия есть, но deb-пакета нет
        Assert.Equal(HttpStatusCode.NotFound, (await GetPackageAsync(agent.Cert, TargetVersion, "deb")).StatusCode);
    }

    [Fact]
    public void Сервис_пакетов_считает_sha256_и_размер()
    {
        var svc = new AgentUpdatePackageService();
        Assert.True(svc.TryResolve(TargetVersion, "rpm", out var path, out var sha, out var size));
        Assert.Equal(TargetBytes.Length, size);
        Assert.Equal(Convert.ToHexString(SHA256.HashData(TargetBytes)).ToLowerInvariant(), sha);
        Assert.StartsWith(Path.GetFullPath(AgentInstallScripts.PackagesRoot()), path, StringComparison.OrdinalIgnoreCase);
        Assert.False(svc.TryResolve("../" + TargetVersion, "rpm", out _, out _, out _));
        Assert.False(svc.TryResolve(UnknownVersion, "rpm", out _, out _, out _));
    }

    // ───────── poll: PackageFormat → AgentUpdate ─────────

    [Fact]
    public async Task Poll_сохраняет_PackageFormat_и_отдаёт_AgentUpdate_с_откатом()
    {
        using var agent = await EnrollAsync(approve: true);
        var requestId = await OpenUpdateRequestAsync(agent.HostId, TargetVersion);

        var poll = await PollAsync(agent.Cert, RollbackVersion, packageFormat: "rpm");
        var upd = poll.AgentUpdate;
        Assert.NotNull(upd);
        Assert.Equal(requestId, upd.RequestId);
        Assert.Equal(TargetVersion, upd.Version);
        Assert.Equal("rpm", upd.Format);
        Assert.Equal(TargetBytes.Length, upd.Size);
        Assert.Equal(Convert.ToHexString(SHA256.HashData(TargetBytes)).ToLowerInvariant(), upd.Sha256);
        Assert.Equal($"/api/agent/update/{TargetVersion}/rpm", upd.Url);
        Assert.Equal(RollbackVersion, upd.RollbackVersion);
        Assert.Equal(RollbackBytes.Length, upd.RollbackSize);
        Assert.Equal(Convert.ToHexString(SHA256.HashData(RollbackBytes)).ToLowerInvariant(), upd.RollbackSha256);
        Assert.Equal($"/api/agent/update/{RollbackVersion}/rpm", upd.RollbackUrl);
        Assert.False(upd.AllowNoRollback);
        Assert.Equal(10, upd.GuardMinutes);

        await using var scope = _factory.Services.CreateAsyncScope();
        var host = await scope.ServiceProvider.GetRequiredService<MkFwDbContext>().Hosts.AsNoTracking()
            .SingleAsync(h => h.Id == agent.HostId);
        Assert.Equal("rpm", host.PackageFormat);
    }

    [Fact]
    public async Task Poll_без_пакета_отката_отдаёт_AgentUpdate_без_полей_отката()
    {
        using var agent = await EnrollAsync(approve: true);
        await OpenUpdateRequestAsync(agent.HostId, TargetVersion, allowNoRollback: true);

        // агент 98.7.3: пакета этой версии на сервере нет
        var poll = await PollAsync(agent.Cert, "98.7.3", packageFormat: "rpm");
        Assert.NotNull(poll.AgentUpdate);
        Assert.Null(poll.AgentUpdate.RollbackVersion);
        Assert.Null(poll.AgentUpdate.RollbackUrl);
        Assert.Null(poll.AgentUpdate.RollbackSha256);
        Assert.True(poll.AgentUpdate.AllowNoRollback);
    }

    [Fact]
    public async Task Poll_старого_агента_без_PackageFormat_AgentUpdate_не_получает()
    {
        using var agent = await EnrollAsync(approve: true);
        await OpenUpdateRequestAsync(agent.HostId, TargetVersion);
        var poll = await PollAsync(agent.Cert, RollbackVersion, packageFormat: null);
        Assert.Null(poll.AgentUpdate);
    }

    [Fact]
    public async Task Poll_без_открытого_запроса_AgentUpdate_null()
    {
        using var agent = await EnrollAsync(approve: true);
        var poll = await PollAsync(agent.Cert, RollbackVersion, packageFormat: "rpm");
        Assert.Null(poll.AgentUpdate);
    }

    [Fact]
    public async Task Poll_с_целевой_версией_отмечает_Installed_и_поручение_пропадает()
    {
        using var agent = await EnrollAsync(approve: true);
        await OpenUpdateRequestAsync(agent.HostId, TargetVersion);

        var poll = await PollAsync(agent.Cert, TargetVersion, packageFormat: "rpm");
        Assert.Null(poll.AgentUpdate);
        await using var scope = _factory.Services.CreateAsyncScope();
        var host = await scope.ServiceProvider.GetRequiredService<MkFwDbContext>().Hosts.AsNoTracking()
            .SingleAsync(h => h.Id == agent.HostId);
        Assert.Equal(HostUpdateStatus.Installed, host.UpdateStatus);
        Assert.NotNull(host.UpdateFinishedAtUtc);
    }

    // ───────── POST /api/agent/update-result ─────────

    [Fact]
    public async Task UpdateResult_свой_RequestId_меняет_статус_хоста()
    {
        using var agent = await EnrollAsync(approve: true);
        var requestId = await OpenUpdateRequestAsync(agent.HostId, TargetVersion);

        var started = await PostResultAsync(agent.Cert, requestId, "Started", null, null);
        Assert.Equal(HttpStatusCode.OK, started.StatusCode);
        Assert.Equal(HostUpdateStatus.Started, (await LoadHostAsync(agent.HostId)).UpdateStatus);

        var detail = new string('x', 5000);
        var failed = await PostResultAsync(agent.Cert, requestId, "RolledBack", "InstallFailed", detail);
        Assert.Equal(HttpStatusCode.OK, failed.StatusCode);
        var host = await LoadHostAsync(agent.HostId);
        Assert.Equal(HostUpdateStatus.RolledBack, host.UpdateStatus);
        Assert.Equal("InstallFailed", host.UpdateReason);
        Assert.NotNull(host.UpdateDetail);
        Assert.True(host.UpdateDetail.Length <= AgentUpdateResultService.MaxDetailBytes);
        Assert.NotNull(host.UpdateFinishedAtUtc);
    }

    [Fact]
    public async Task UpdateResult_чужой_RequestId_игнорируется_плохой_статус_400()
    {
        using var agent = await EnrollAsync(approve: true);
        await OpenUpdateRequestAsync(agent.HostId, TargetVersion);

        var foreign = await PostResultAsync(agent.Cert, Guid.NewGuid(), "Installed", null, null);
        Assert.Equal(HttpStatusCode.OK, foreign.StatusCode);
        Assert.Equal(HostUpdateStatus.Pending, (await LoadHostAsync(agent.HostId)).UpdateStatus);

        var bad = await PostResultAsync(agent.Cert, Guid.NewGuid(), "Hacked", null, null);
        Assert.Equal(HttpStatusCode.BadRequest, bad.StatusCode);

        var noCert = await AuthTestHelper.CreateClient(_factory).PostAsJsonAsync(
            "/api/agent/update-result",
            new UpdateResultRequest { RequestId = Guid.NewGuid(), FromVersion = "1.0.0", ToVersion = "1.0.1", Status = "Installed" },
            JsonOptions);
        Assert.Equal(HttpStatusCode.Unauthorized, noCert.StatusCode);
    }

    [Theory]
    [InlineData("NoRollbackPackage", "Нет пакета для отката")]
    [InlineData("HashMismatch", "Хэш пакета не совпал")]
    [InlineData("DiskSpace", "Недостаточно места на диске")]
    [InlineData("InstallFailed", "Установка не удалась")]
    [InlineData("NoContact", "Новая версия не вышла на связь — выполнен откат")]
    [InlineData("DownloadFailed", "Не удалось скачать пакет")]
    public void Причины_показываются_по_русски_без_кодов(string code, string expected) =>
        Assert.Equal(expected, AgentUpdateResultService.ReasonRu(code));

    [Fact]
    public void ShortReason_берёт_краткий_текст_до_разделителя()
    {
        var detail = "Новая версия не вышла на связь за 10 мин — возвращена версия 0.13.0.\n---\nguard.done: outcome=rollback_ok";
        Assert.Equal(
            "Новая версия не вышла на связь за 10 мин — возвращена версия 0.13.0.",
            AgentUpdateResultService.ShortReason("NoContact", detail));
        Assert.Contains("guard.done", AgentUpdateResultService.RawDetail(detail));
    }

    [Fact]
    public async Task UpdateResult_слишком_большое_тело_413()
    {
        using var agent = await EnrollAsync(approve: true);
        var requestId = await OpenUpdateRequestAsync(agent.HostId, TargetVersion);
        var huge = new string('y', AgentUpdateResultService.MaxBodyBytes + 2048);
        var client = AuthTestHelper.CreateClient(_factory);
        using var req = new HttpRequestMessage(HttpMethod.Post, "/api/agent/update-result");
        req.Headers.Add(AgentMtlsMiddleware.TestClientCertHeader, Convert.ToBase64String(agent.Cert.Export(X509ContentType.Cert)));
        req.Content = JsonContent.Create(
            new UpdateResultRequest
            {
                RequestId = requestId,
                FromVersion = RollbackVersion,
                ToVersion = TargetVersion,
                Status = "Failed",
                Detail = huge,
            },
            options: JsonOptions);
        var resp = await client.SendAsync(req);
        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, resp.StatusCode);
    }

    [Fact]
    public async Task UpdateResult_поздний_Started_не_откатывает_Installed_и_ToVersion_должен_совпасть()
    {
        using var agent = await EnrollAsync(approve: true);
        var requestId = await OpenUpdateRequestAsync(agent.HostId, TargetVersion);

        var badInstall = await PostResultAsync(agent.Cert, requestId, "Installed", null, null, toVersion: "9.9.9");
        Assert.Equal(HttpStatusCode.OK, badInstall.StatusCode);
        var host = await LoadHostAsync(agent.HostId);
        Assert.Equal(HostUpdateStatus.Failed, host.UpdateStatus);
        Assert.Equal("VersionMismatch", host.UpdateReason);

        // новый цикл
        requestId = await OpenUpdateRequestAsync(agent.HostId, TargetVersion);
        Assert.Equal(HttpStatusCode.OK, (await PostResultAsync(agent.Cert, requestId, "Installed", null, null)).StatusCode);
        host = await LoadHostAsync(agent.HostId);
        Assert.Equal(HostUpdateStatus.Installed, host.UpdateStatus);
        Assert.False(host.UpdateAllowNoRollback);

        Assert.Equal(HttpStatusCode.OK, (await PostResultAsync(agent.Cert, requestId, "Started", null, null)).StatusCode);
        host = await LoadHostAsync(agent.HostId);
        Assert.Equal(HostUpdateStatus.Installed, host.UpdateStatus); // не откатился
    }

    [Fact]
    public void TruncateDetail_один_проход_по_байтам()
    {
        var s = new string('ж', 3000); // 2 байта в UTF-8
        var t = AgentUpdateResultService.TruncateDetail(s);
        Assert.NotNull(t);
        Assert.True(Encoding.UTF8.GetByteCount(t!) <= AgentUpdateResultService.MaxDetailBytes);
        Assert.True(t!.Length < s.Length);
    }

    [Fact]
    public void PackageFormatDetector_Windows_msi_только_путь_И_реестр()
    {
        var pfPath = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "MKFW", "Agent", "mkfw-agent.exe");
        var other = Path.Combine(Path.GetTempPath(), "mkfw-agent.exe");

        Assert.True(PackageFormatDetector.IsUnderMsiInstallDir(pfPath));
        Assert.False(PackageFormatDetector.IsUnderMsiInstallDir(other));
        // И: путь MSI + продукт в реестре
        Assert.True(PackageFormatDetector.IsWindowsMsiInstall(pfPath, _ => true));
        Assert.False(PackageFormatDetector.IsWindowsMsiInstall(pfPath, _ => false));
        Assert.False(PackageFormatDetector.IsWindowsMsiInstall(other, _ => true));

        // Detect: windowsMsiInstalled подменяет проверку целиком (как в проде IsWindowsMsiInstall)
        Assert.Equal("msi", PackageFormatDetector.Detect(
            ownBinaryPath: pfPath, isWindows: true, windowsMsiInstalled: p => IsWindowsMsiInstallWired(p, true)));
        Assert.Null(PackageFormatDetector.Detect(
            ownBinaryPath: other, isWindows: true, windowsMsiInstalled: p => IsWindowsMsiInstallWired(p, true)));
    }

    private static bool IsWindowsMsiInstallWired(string? path, bool registryOk) =>
        PackageFormatDetector.IsWindowsMsiInstall(path, _ => registryOk);

    // ───────── helpers ─────────

    private void Place(string root, string fileName, byte[] bytes)
    {
        var path = Path.Combine(root, fileName);
        File.WriteAllBytes(path, bytes);
        _createdFiles.Add(path);
    }

    private async Task<HttpResponseMessage> GetPackageAsync(X509Certificate2 cert, string version, string format)
    {
        var client = AuthTestHelper.CreateClient(_factory);
        using var req = new HttpRequestMessage(HttpMethod.Get, $"/api/agent/update/{version}/{format}");
        req.Headers.Add(AgentMtlsMiddleware.TestClientCertHeader, Convert.ToBase64String(cert.Export(X509ContentType.Cert)));
        return await client.SendAsync(req);
    }

    private async Task<PollResponse> PollAsync(X509Certificate2 cert, string agentVersion, string? packageFormat)
    {
        var client = AuthTestHelper.CreateClient(_factory);
        using var req = new HttpRequestMessage(HttpMethod.Post, "/api/agent/poll");
        req.Headers.Add(AgentMtlsMiddleware.TestClientCertHeader, Convert.ToBase64String(cert.Export(X509ContentType.Cert)));
        req.Content = JsonContent.Create(
            new PollRequest
            {
                AgentVersion = agentVersion,
                Hostname = "su-host",
                OsVersion = "1",
                IpAddresses = ["10.0.0.5"],
                PackageFormat = packageFormat,
            },
            options: JsonOptions);
        var resp = await client.SendAsync(req);
        var body = await resp.Content.ReadAsStringAsync();
        Assert.True(resp.IsSuccessStatusCode, body);
        return JsonSerializer.Deserialize<PollResponse>(body, JsonOptions)!;
    }

    private async Task<HttpResponseMessage> PostResultAsync(
        X509Certificate2 cert, Guid requestId, string status, string? reason, string? detail, string? toVersion = null)
    {
        var client = AuthTestHelper.CreateClient(_factory);
        using var req = new HttpRequestMessage(HttpMethod.Post, "/api/agent/update-result");
        req.Headers.Add(AgentMtlsMiddleware.TestClientCertHeader, Convert.ToBase64String(cert.Export(X509ContentType.Cert)));
        req.Content = JsonContent.Create(
            new UpdateResultRequest
            {
                RequestId = requestId,
                FromVersion = RollbackVersion,
                ToVersion = toVersion ?? TargetVersion,
                Status = status,
                Reason = reason,
                Detail = detail,
            },
            options: JsonOptions);
        return await client.SendAsync(req);
    }

    private async Task<Guid> OpenUpdateRequestAsync(Guid hostId, string target, bool allowNoRollback = false)
    {
        await using var scope = _factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
        var host = await db.Hosts.SingleAsync(h => h.Id == hostId);
        var id = Guid.NewGuid();
        host.UpdateRequestId = id;
        host.UpdateTargetVersion = target;
        host.UpdateStatus = HostUpdateStatus.Pending;
        host.UpdateAllowNoRollback = allowNoRollback;
        host.UpdateRequestedAtUtc = DateTimeOffset.UtcNow;
        await db.SaveChangesAsync();
        return id;
    }

    private async Task<Host> LoadHostAsync(Guid hostId)
    {
        await using var scope = _factory.Services.CreateAsyncScope();
        return await scope.ServiceProvider.GetRequiredService<MkFwDbContext>().Hosts.AsNoTracking()
            .SingleAsync(h => h.Id == hostId);
    }

    private async Task<EnrolledAgent> EnrollAsync(bool approve)
    {
        string raw;
        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var tokens = scope.ServiceProvider.GetRequiredService<EnrollTokenService>();
            (_, raw) = await tokens.CreateAsync("admin", UserRole.Admin, "su-" + Guid.NewGuid().ToString("N")[..8], 1, 1);
        }

        var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var csr = new CertificateRequest("CN=tmp", key, HashAlgorithmName.SHA256).CreateSigningRequestPem();
        var machineId = "su-" + Guid.NewGuid().ToString("N");
        var resp = await AuthTestHelper.CreateClient(_factory).PostAsJsonAsync("/api/agent/enroll", new EnrollRequest
        {
            Token = raw,
            MachineId = machineId,
            Hostname = "su-" + machineId[3..11],
            OsFamily = "Linux",
            OsName = "Linux",
            OsVersion = "6.1",
            AgentVersion = RollbackVersion,
            IpAddresses = ["10.0.0.5"],
            CsrPem = csr,
        }, JsonOptions);
        var body = await resp.Content.ReadAsStringAsync();
        Assert.True(resp.IsSuccessStatusCode, body);
        var enroll = JsonSerializer.Deserialize<EnrollResponse>(body, JsonOptions)!;

        if (approve)
        {
            await using var scope = _factory.Services.CreateAsyncScope();
            await scope.ServiceProvider.GetRequiredService<HostApprovalService>()
                .ApproveAsync([enroll.HostId], "admin", UserRole.Admin);
        }

        using var cert = X509Certificate2.CreateFromPem(enroll.CertificatePem);
        using var withKey = cert.CopyWithPrivateKey(key);
        var loaded = X509CertificateLoader.LoadPkcs12(
            withKey.Export(X509ContentType.Pfx), null, X509KeyStorageFlags.Exportable | X509KeyStorageFlags.UserKeySet);
        return new EnrolledAgent(enroll.HostId, loaded, key);
    }

    private sealed class EnrolledAgent(Guid hostId, X509Certificate2 cert, ECDsa key) : IDisposable
    {
        public Guid HostId { get; } = hostId;

        public X509Certificate2 Cert { get; } = cert;

        public void Dispose()
        {
            Cert.Dispose();
            key.Dispose();
        }
    }
}
