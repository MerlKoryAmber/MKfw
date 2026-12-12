using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Logging;
using MkFw.Agent;
using MkFw.Agent.Configuration;

namespace MkFw.Tests;

public sealed class CaBootstrapTests
{
    [Fact]
    public async Task Совпавший_отпечаток_сохраняет_ca()
    {
        var dir = Path.Combine(Path.GetTempPath(), "mkfw-ca-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var pem = Encoding.UTF8.GetBytes("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n");
            var fp = Convert.ToHexString(SHA256.HashData(pem)).ToLowerInvariant();
            var caPath = Path.Combine(dir, "ca.pem");
            var result = await CaBootstrap.TryFetchAndSaveAsync(
                "https://example.local:8444",
                fp,
                caPath,
                new StubCaDownloader(pem),
                CancellationToken.None);

            Assert.True(result.Matched);
            Assert.True(result.Saved);
            Assert.True(File.Exists(caPath));
            Assert.Equal(pem, File.ReadAllBytes(caPath));
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public async Task Несовпавший_отпечаток_не_сохраняет_ca()
    {
        var dir = Path.Combine(Path.GetTempPath(), "mkfw-ca-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var pem = Encoding.UTF8.GetBytes("-----BEGIN CERTIFICATE-----\nother\n-----END CERTIFICATE-----\n");
            var caPath = Path.Combine(dir, "ca.pem");
            var result = await CaBootstrap.TryFetchAndSaveAsync(
                "https://example.local:8444",
                new string('a', 64),
                caPath,
                new StubCaDownloader(pem),
                CancellationToken.None);

            Assert.False(result.Matched);
            Assert.False(result.Saved);
            Assert.False(File.Exists(caPath));
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public async Task EnsureCa_при_совпадении_пишет_файл()
    {
        var dir = Path.Combine(Path.GetTempPath(), "mkfw-ca-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var pem = Encoding.UTF8.GetBytes("pem-bytes");
            var fp = Convert.ToHexString(SHA256.HashData(pem)).ToLowerInvariant();
            var opts = new AgentOptions
            {
                ServerUrl = "https://example.local:8444",
                DataDir = dir,
                CaFingerprintSha256 = fp,
            };
            using var loggerFactory = LoggerFactory.Create(_ => { });
            var logger = loggerFactory.CreateLogger("test");

            await CaBootstrap.EnsureCaAsync(opts, dir, new StubCaDownloader(pem), logger, CancellationToken.None);

            Assert.True(File.Exists(AgentPaths.CaPath(dir)));
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    private sealed class StubCaDownloader(byte[] bytes) : ICaDownloader
    {
        public Task<byte[]> DownloadCaAsync(string serverUrl, CancellationToken ct) =>
            Task.FromResult(bytes);
    }
}
