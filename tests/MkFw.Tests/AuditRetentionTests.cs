using Microsoft.Extensions.DependencyInjection;
using MkFw.Server.Audit;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;
using MkFw.Server.Settings;

namespace MkFw.Tests;

public sealed class AuditRetentionTests : IClassFixture<MkFwWebApplicationFactory>
{
    private readonly MkFwWebApplicationFactory _factory;

    public AuditRetentionTests(MkFwWebApplicationFactory factory) => _factory = factory;

    [Fact]
    public async Task Purge_deletes_entries_older_than_retention()
    {
        await AuthTestHelper.SetSettingAsync(_factory, SettingRegistry.AuditRetentionDaysKey, "30");

        await using var scope = _factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
        var audit = scope.ServiceProvider.GetRequiredService<IAuditService>();

        var oldTarget = "old_" + Guid.NewGuid().ToString("N");
        var freshTarget = "fresh_" + Guid.NewGuid().ToString("N");
        db.AuditEntries.Add(new AuditEntry
        {
            TimeUtc = DateTimeOffset.UtcNow.AddDays(-40),
            Actor = "система",
            Action = AuditActions.LoginSuccess,
            Target = oldTarget,
        });
        db.AuditEntries.Add(new AuditEntry
        {
            TimeUtc = DateTimeOffset.UtcNow.AddDays(-1),
            Actor = "система",
            Action = AuditActions.LoginSuccess,
            Target = freshTarget,
        });
        await db.SaveChangesAsync();

        var deleted = await audit.PurgeExpiredAsync();
        Assert.True(deleted >= 1);

        // прямо по БД: страница журнала (новые сверху) зависит от числа записей других тестов
        db.ChangeTracker.Clear();
        Assert.False(db.AuditEntries.Any(x => x.Target == oldTarget));
        Assert.True(db.AuditEntries.Any(x => x.Target == freshTarget));
    }
}

