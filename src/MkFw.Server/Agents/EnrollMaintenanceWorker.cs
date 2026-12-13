using Microsoft.EntityFrameworkCore;
using MkFw.Server.Data;
using MkFw.Server.Settings;

namespace MkFw.Server.Agents;

public sealed class EnrollMaintenanceWorker(
    IServiceScopeFactory scopeFactory,
    ILogger<EnrollMaintenanceWorker> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            var delayMin = SettingRegistry.AgentPackageCacheCleanupMinutesDefault;
            try
            {
                await using var scope = scopeFactory.CreateAsyncScope();
                var settings = scope.ServiceProvider.GetRequiredService<ISettingsService>();
                delayMin = await settings
                    .GetIntAsync(SettingRegistry.AgentPackageCacheCleanupMinutesKey, stoppingToken)
                    .ConfigureAwait(false);
                var autoDays = await settings
                    .GetIntAsync(SettingRegistry.AgentApprovalAutoRejectDaysKey, stoppingToken)
                    .ConfigureAwait(false);

                var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
                var now = DateTimeOffset.UtcNow;
                var valid = await db.EnrollTokens.AsNoTracking()
                    .ToListAsync(stoppingToken)
                    .ConfigureAwait(false);
                var validIds = valid
                    .Where(t => EnrollTokenRules.IsValid(t, now))
                    .Select(t => t.Id)
                    .ToHashSet();
                var opts = scope.ServiceProvider.GetRequiredService<Microsoft.Extensions.Options.IOptions<MkFw.Server.Configuration.MkFwOptions>>();
                EnrollPackageCache.PurgeInvalidTokens(opts.Value.DataDir, validIds);

                if (autoDays > 0)
                {
                    var n = await scope.ServiceProvider.GetRequiredService<HostApprovalService>()
                        .RejectExpiredApplicationsAsync(autoDays, stoppingToken)
                        .ConfigureAwait(false);
                    if (n > 0)
                    {
                        logger.LogInformation("Автоотклонение заявок: {Count}", n);
                    }
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                logger.LogWarning(ex, "Сбой обслуживания enroll (кэш пакетов / автоотклонение)");
            }

            try
            {
                await Task.Delay(TimeSpan.FromMinutes(Math.Max(5, delayMin)), stoppingToken)
                    .ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
        }
    }
}
