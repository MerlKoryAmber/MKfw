using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;

namespace MkFw.Tests;

public class MkFwWebApplicationFactory : WebApplicationFactory<Program>
{
    private readonly string _dataDir = Path.Combine(Path.GetTempPath(), "mkfw-tests", Guid.NewGuid().ToString("N"));

    protected virtual bool DevPasswordless => false;

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        Directory.CreateDirectory(_dataDir);
        builder.UseEnvironment("Testing");
        // UseSetting надёжнее in-memory: Program читает MkFw:DataDir до части callback-ов.
        builder.UseSetting("MkFw:DataDir", _dataDir);
        builder.UseSetting("MkFw:PanelPort", "8443");
        builder.UseSetting("MkFw:AgentPort", "8444");
        builder.UseSetting("MkFw:DevPasswordlessLogin", DevPasswordless ? "true" : "false");
        builder.UseSetting("MkFw:TestOnlyAllowClientCertHeader", "true");
        builder.ConfigureAppConfiguration((_, config) =>
        {
            config.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["MkFw:DataDir"] = _dataDir,
                ["MkFw:PanelPort"] = "8443",
                ["MkFw:AgentPort"] = "8444",
                ["MkFw:DevPasswordlessLogin"] = DevPasswordless ? "true" : "false",
                ["MkFw:TestOnlyAllowClientCertHeader"] = "true",
            });
        });
    }

    protected override void Dispose(bool disposing)
    {
        base.Dispose(disposing);
        if (!disposing)
        {
            return;
        }

        try
        {
            if (Directory.Exists(_dataDir))
            {
                Directory.Delete(_dataDir, recursive: true);
            }
        }
        catch
        {
            // temp cleanup best-effort
        }
    }
}
