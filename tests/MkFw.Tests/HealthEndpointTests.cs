using System.Net;
using System.Net.Http.Json;
using MkFw.Contracts;

namespace MkFw.Tests;

public sealed class HealthEndpointTests : IClassFixture<MkFwWebApplicationFactory>
{
    private readonly MkFwWebApplicationFactory _factory;

    public HealthEndpointTests(MkFwWebApplicationFactory factory) => _factory = factory;

    [Fact]
    public async Task Health_returns_ok_and_product_version()
    {
        var client = _factory.CreateClient();
        var response = await client.GetAsync("/health");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = await response.Content.ReadFromJsonAsync<HealthResponse>();
        Assert.NotNull(body);
        Assert.Equal("ok", body.Status);
        Assert.Equal("server", body.Component);
        // версия продукта — единственный источник <Version> в Directory.Build.props
        var expected = typeof(Program).Assembly
            .GetCustomAttributes(typeof(System.Reflection.AssemblyInformationalVersionAttribute), false)
            .Cast<System.Reflection.AssemblyInformationalVersionAttribute>()
            .Single().InformationalVersion.Split('+')[0];
        Assert.Matches(@"^\d+\.\d+\.\d+$", body.Version);
        Assert.Equal(expected, body.Version);
    }
}
