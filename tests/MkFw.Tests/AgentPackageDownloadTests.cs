using System.Net;
using System.Text;
using Microsoft.Extensions.DependencyInjection;
using MkFw.Server.Agents;
using MkFw.Server.Data;

namespace MkFw.Tests;

public sealed class AgentPackageDownloadTests : IClassFixture<MkFwWebApplicationFactory>
{
    private readonly MkFwWebApplicationFactory _factory;

    public AgentPackageDownloadTests(MkFwWebApplicationFactory factory) => _factory = factory;

    [Fact]
    public async Task Без_входа_редирект_на_login()
    {
        EnsureDummyPackage();
        var client = AuthTestHelper.CreateClient(_factory);
        var resp = await client.GetAsync($"/downloads/agent/{AgentInstallScripts.MsiFileName()}");
        Assert.Equal(HttpStatusCode.Redirect, resp.StatusCode);
        Assert.Contains("/login", resp.Headers.Location?.OriginalString ?? "", StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Path_traversal_и_неизвестное_имя_404()
    {
        using var authed = await LoginAsync();
        var bad1 = await authed.GetAsync("/downloads/agent/../MkFw.Server.dll");
        Assert.Equal(HttpStatusCode.NotFound, bad1.StatusCode);

        var bad2 = await authed.GetAsync("/downloads/agent/not-a-real-package.msi");
        Assert.Equal(HttpStatusCode.NotFound, bad2.StatusCode);
    }

    [Fact]
    public async Task С_входом_отдаёт_пакет_текущей_версии()
    {
        EnsureDummyPackage();
        using var authed = await LoginAsync();
        var name = AgentInstallScripts.MsiFileName();
        var resp = await authed.GetAsync($"/downloads/agent/{name}");
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        var bytes = await resp.Content.ReadAsByteArrayAsync();
        Assert.True(bytes.Length > 0);
    }

    [Fact]
    public void Команды_содержат_адрес_отпечаток_токен_и_имена_файлов()
    {
        var fp = new string('b', 64);
        var token = "enrollTok_1";
        var address = "mkfw.example.lan:8444";
        var win = InstallCommandBuilder.BuildWindowsMsiexec(address, fp, token);
        var rpm = InstallCommandBuilder.BuildLinuxRpmInstall();
        var deb = InstallCommandBuilder.BuildLinuxDebInstall();
        var cfg = InstallCommandBuilder.BuildLinuxConfigure(address, fp, token);

        Assert.Contains(AgentInstallScripts.MsiFileName(), win);
        Assert.Contains(address, win);
        Assert.Contains(fp, win);
        Assert.Contains(token, win);

        Assert.Contains(AgentInstallScripts.RpmFileName(), rpm);
        Assert.Contains(AgentInstallScripts.DebFileName(), deb);
        Assert.Contains(address, cfg);
        Assert.Contains(fp, cfg);
        Assert.Contains(token, cfg);
        Assert.Contains("mkfw-agent configure", cfg);
    }

    private async Task<HttpClient> LoginAsync()
    {
        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
            var admin = db.Users.FirstOrDefault(x => x.Login.ToLower() == "admin");
            if (admin is not null)
            {
                admin.FailedAttempts = 0;
                admin.LockedUntilUtc = null;
                await db.SaveChangesAsync();
            }
        }

        var client = AuthTestHelper.CreateClient(_factory);
        var (resp, html) = await AuthTestHelper.LoginAsync(client, "admin", "admin");
        Assert.True(
            resp.StatusCode is HttpStatusCode.Redirect or HttpStatusCode.Found or HttpStatusCode.SeeOther,
            $"login status {resp.StatusCode}; html={(html is null ? "null" : html[..Math.Min(120, html.Length)])}");
        return client;
    }

    private static void EnsureDummyPackage()
    {
        var root = AgentInstallScripts.PackagesRoot();
        Directory.CreateDirectory(root);
        var path = Path.Combine(root, AgentInstallScripts.MsiFileName());
        if (!File.Exists(path))
        {
            File.WriteAllBytes(path, Encoding.UTF8.GetBytes("dummy-msi"));
        }
    }
}
