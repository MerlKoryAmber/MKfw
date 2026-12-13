using Microsoft.AspNetCore.DataProtection;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using MkFw.Server.Audit;
using MkFw.Server.Auth.Ad;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;
using MkFw.Server.Settings;

namespace MkFw.Tests;

public sealed class SettingsServiceTests : IAsyncLifetime
{
    private readonly SqliteConnection _connection;
    private readonly DbContextOptions<MkFwDbContext> _options;
    private readonly ServiceProvider _sp;

    public SettingsServiceTests()
    {
        _connection = new SqliteConnection("Data Source=:memory:");
        _connection.Open();
        _options = new DbContextOptionsBuilder<MkFwDbContext>()
            .UseSqlite(_connection)
            .Options;

        using var db = new MkFwDbContext(_options);
        db.Database.EnsureCreated();
        // изменение настроек проверяет действующего администратора по БД (ActorGuard)
        db.Users.Add(new User
        {
            Id = Guid.NewGuid(),
            Login = "admin",
            DisplayName = "Администратор",
            PasswordHash = "x",
            Role = UserRole.Admin,
            AuthSource = UserAuthSource.Local,
            IsBuiltIn = true,
            CreatedAtUtc = DateTimeOffset.UtcNow,
        });
        db.SaveChanges();

        var services = new ServiceCollection();
        services.AddDataProtection().SetApplicationName("MkFw.Tests");
        services.AddSingleton<ISettingSecretProtector, SettingSecretProtector>();
        services.AddSingleton(_options);
        services.AddScoped<MkFwDbContext>(_ => new MkFwDbContext(_options));
        services.AddScoped<IAuditService, AuditService>();
        services.AddScoped<ISettingsService, SettingsService>();
        _sp = services.BuildServiceProvider();
    }

    public Task InitializeAsync() => Task.CompletedTask;

    [Fact]
    public async Task GetInt_returns_default_when_missing()
    {
        await using var scope = _sp.CreateAsyncScope();
        var service = scope.ServiceProvider.GetRequiredService<ISettingsService>();

        var value = await service.GetIntAsync(SettingRegistry.AgentPollIntervalSecondsKey);

        Assert.Equal(SettingRegistry.AgentPollIntervalSecondsDefault, value);
    }

    [Fact]
    public async Task GetInt_returns_value_from_database()
    {
        await using var scope = _sp.CreateAsyncScope();
        var service = scope.ServiceProvider.GetRequiredService<ISettingsService>();
        await service.SetAsync(SettingRegistry.AgentPollIntervalSecondsKey, "120", "admin", UserRole.Admin);

        var value = await service.GetIntAsync(SettingRegistry.AgentPollIntervalSecondsKey);

        Assert.Equal(120, value);
    }

    [Fact]
    public async Task Set_rejects_value_below_minimum()
    {
        await using var scope = _sp.CreateAsyncScope();
        var service = scope.ServiceProvider.GetRequiredService<ISettingsService>();

        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
            service.SetAsync(SettingRegistry.AgentPollIntervalSecondsKey, "10", "admin", UserRole.Admin));
    }

    [Fact]
    public async Task Set_rejects_value_above_maximum()
    {
        await using var scope = _sp.CreateAsyncScope();
        var service = scope.ServiceProvider.GetRequiredService<ISettingsService>();

        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
            service.SetAsync(SettingRegistry.AgentPollIntervalSecondsKey, "90000", "admin", UserRole.Admin));
    }

    [Fact]
    public async Task Set_rejects_readonly_actor()
    {
        await using var scope = _sp.CreateAsyncScope();
        var service = scope.ServiceProvider.GetRequiredService<ISettingsService>();

        await Assert.ThrowsAsync<MkFw.Server.Users.PanelAccessException>(() =>
            service.SetAsync(SettingRegistry.AgentPollIntervalSecondsKey, "120", "ro", UserRole.ReadOnly));
    }

    [Fact]
    public async Task Set_writes_audit_with_before_after()
    {
        await using var scope = _sp.CreateAsyncScope();
        var service = scope.ServiceProvider.GetRequiredService<ISettingsService>();
        var audit = scope.ServiceProvider.GetRequiredService<IAuditService>();

        await service.SetAsync(SettingRegistry.PanelSessionIdleMinutesKey, "45", "admin", UserRole.Admin);

        var rows = await audit.QueryAsync(new AuditQuery { Action = AuditActions.SettingChange, PageSize = 10 });
        Assert.Contains(rows.Items, x =>
            x.Target == SettingRegistry.PanelSessionIdleMinutesKey
            && x.Before == SettingRegistry.PanelSessionIdleMinutesDefault.ToString()
            && x.After == "45"
            && x.Actor == "admin");
    }

    public async Task DisposeAsync()
    {
        await _sp.DisposeAsync();
        await _connection.DisposeAsync();
    }
}
