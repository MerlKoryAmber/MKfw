using Microsoft.EntityFrameworkCore;
using MkFw.Server.Data;
using MkFw.Server.Settings;

namespace MkFw.Server.Agents;

public sealed class LastSeenFlushWorker(
    IServiceScopeFactory scopeFactory,
    LastSeenStore store,
    ILogger<LastSeenFlushWorker> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            var flushSeconds = SettingRegistry.AgentLastSeenFlushSecondsDefault;
            try
            {
                await using var scope = scopeFactory.CreateAsyncScope();
                var settings = scope.ServiceProvider.GetRequiredService<ISettingsService>();
                flushSeconds = await settings
                    .GetIntAsync(SettingRegistry.AgentLastSeenFlushSecondsKey, stoppingToken)
                    .ConfigureAwait(false);

                var snapshot = store.SnapshotAndClear();
                if (snapshot.Count > 0)
                {
                    var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
                    foreach (var (hostId, at) in snapshot)
                    {
                        var host = await db.Hosts.FirstOrDefaultAsync(h => h.Id == hostId, stoppingToken)
                            .ConfigureAwait(false);
                        if (host is null || host.IsRevoked)
                        {
                            continue;
                        }

                        if (host.LastSeenAtUtc is null || at > host.LastSeenAtUtc)
                        {
                            host.LastSeenAtUtc = at;
                        }
                    }

                    await db.SaveChangesAsync(stoppingToken).ConfigureAwait(false);
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                logger.LogWarning(ex, "Сбой сброса LastSeen в БД");
            }

            try
            {
                await Task.Delay(TimeSpan.FromSeconds(Math.Max(10, flushSeconds)), stoppingToken)
                    .ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
        }
    }
}
