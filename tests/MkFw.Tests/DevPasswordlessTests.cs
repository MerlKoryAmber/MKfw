using System.Net;
using Microsoft.Extensions.DependencyInjection;
using MkFw.Server.Audit;
using MkFw.Server.Users;

namespace MkFw.Tests;

public sealed class DevPasswordlessFactory : MkFwWebApplicationFactory
{
    protected override bool DevPasswordless => true;
}

/// <summary>Режим разработки «вход без пароля»: по умолчанию выключен, включённый — пишет в журнал.</summary>
public sealed class DevPasswordlessOffTests : IClassFixture<MkFwWebApplicationFactory>
{
    private readonly MkFwWebApplicationFactory _factory;

    public DevPasswordlessOffTests(MkFwWebApplicationFactory factory) => _factory = factory;

    [Fact]
    public async Task Выключен_по_умолчанию_вход_без_пароля_404()
    {
        var client = AuthTestHelper.CreateClient(_factory);
        var page = await client.GetStringAsync("/login");
        Assert.DoesNotContain("dev-login", page);

        var token = AuthTestHelper.ExtractAntiForgery(page);
        Guid adminId;
        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            adminId = (await scope.ServiceProvider.GetRequiredService<IUserService>().FindByLoginAsync("admin"))!.Id;
        }

        var response = await client.PostAsync("/login?handler=Dev", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["userId"] = adminId.ToString(),
            ["__RequestVerificationToken"] = token,
        }));
        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }
}

public sealed class DevPasswordlessOnTests : IClassFixture<DevPasswordlessFactory>
{
    private readonly DevPasswordlessFactory _factory;

    public DevPasswordlessOnTests(DevPasswordlessFactory factory) => _factory = factory;

    [Fact]
    public async Task Включён_вход_без_пароля_и_запись_в_журнал()
    {
        var client = AuthTestHelper.CreateClient(_factory);
        var page = await client.GetStringAsync("/login");
        Assert.Contains("dev-login", page);

        Guid adminId;
        await using (var scope = _factory.Services.CreateAsyncScope())
        {
            adminId = (await scope.ServiceProvider.GetRequiredService<IUserService>().FindByLoginAsync("admin"))!.Id;
        }

        var response = await client.PostAsync("/login?handler=Dev", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["userId"] = adminId.ToString(),
            ["__RequestVerificationToken"] = AuthTestHelper.ExtractAntiForgery(page),
        }));
        Assert.True(response.StatusCode is HttpStatusCode.Redirect or HttpStatusCode.Found or HttpStatusCode.SeeOther);

        var home = await client.GetAsync("/");
        Assert.Equal(HttpStatusCode.OK, home.StatusCode);
        Assert.Contains("dev-banner", await home.Content.ReadAsStringAsync());

        await using var s = _factory.Services.CreateAsyncScope();
        var rows = await s.ServiceProvider.GetRequiredService<IAuditService>()
            .QueryAsync(new AuditQuery { Action = AuditActions.LoginDevPasswordless });
        Assert.NotEmpty(rows.Items);
    }
}
