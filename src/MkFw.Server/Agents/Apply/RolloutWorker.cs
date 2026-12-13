using Microsoft.EntityFrameworkCore;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;

namespace MkFw.Server.Agents.Apply;

/// <summary>Фон выкатки: опрос итогов и отправка порций. Состояние — в БД, переживает рестарт.</summary>
public sealed class RolloutWorker(
    IServiceScopeFactory scopeFactory,
    RolloutWake wake,
    ILogger<RolloutWorker> logger) : BackgroundService
{
    private static readonly TimeSpan Interval = TimeSpan.FromSeconds(5);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                List<Guid> ids;
                await using (var listScope = scopeFactory.CreateAsyncScope())
                {
                    var db = listScope.ServiceProvider.GetRequiredService<MkFwDbContext>();
                    ids = await db.Rollouts.AsNoTracking()
                        .Where(r => r.Status == RolloutStatus.Running
                                    || r.Status == RolloutStatus.WaitingApproval)
                        .Select(r => r.Id)
                        .ToListAsync(stoppingToken)
                        .ConfigureAwait(false);
                }

                foreach (var id in ids)
                {
                    try
                    {
                        await using var scope = scopeFactory.CreateAsyncScope();
                        var progressor = scope.ServiceProvider.GetRequiredService<RolloutProgressor>();
                        await progressor.TickOneAsync(id, stoppingToken).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
                    {
                        throw;
                    }
                    catch (Exception ex)
                    {
                        logger.LogWarning(ex, "Сбой шага выкатки {RolloutId}", id);
                    }
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                logger.LogWarning(ex, "Сбой опроса списка выкаток");
            }

            try
            {
                await wake.WaitAsync(Interval, stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
        }
    }
}
