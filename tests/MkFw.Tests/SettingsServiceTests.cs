using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using MkFw.Server.Data;
using MkFw.Server.Settings;

namespace MkFw.Tests;

public sealed class SettingsServiceTests : IAsyncLifetime
{
    private readonly SqliteConnection _connection;
    private readonly DbContextOptions<MkFwDbContext> _options;

    public SettingsServiceTests()
    {
        _connection = new SqliteConnection("Data Source=:memory:");
        _connection.Open();
        _options = new DbContextOptionsBuilder<MkFwDbContext>()
            .UseSqlite(_connection)
            .Options;

        using var db = new MkFwDbContext(_options);
        db.Database.EnsureCreated();
    }

    public Task InitializeAsync() => Task.CompletedTask;

    [Fact]
    public async Task GetInt_returns_default_when_missing()
    {
        await using var db = new MkFwDbContext(_options);
        var service = new SettingsService(db);

        var value = await service.GetIntAsync(SettingRegistry.AgentPollIntervalSecondsKey);

        Assert.Equal(SettingRegistry.AgentPollIntervalSecondsDefault, value);
    }

    [Fact]
    public async Task GetInt_returns_value_from_database()
    {
        await using var db = new MkFwDbContext(_options);
        var service = new SettingsService(db);
        await service.SetAsync(SettingRegistry.AgentPollIntervalSecondsKey, "120", "test");

        var value = await service.GetIntAsync(SettingRegistry.AgentPollIntervalSecondsKey);

        Assert.Equal(120, value);
    }

    [Fact]
    public async Task Set_rejects_value_below_minimum()
    {
        await using var db = new MkFwDbContext(_options);
        var service = new SettingsService(db);

        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
            service.SetAsync(SettingRegistry.AgentPollIntervalSecondsKey, "10", "test"));
    }

    [Fact]
    public async Task Set_rejects_value_above_maximum()
    {
        await using var db = new MkFwDbContext(_options);
        var service = new SettingsService(db);

        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
            service.SetAsync(SettingRegistry.AgentPollIntervalSecondsKey, "90000", "test"));
    }

    public async Task DisposeAsync()
    {
        await _connection.DisposeAsync();
    }
}
