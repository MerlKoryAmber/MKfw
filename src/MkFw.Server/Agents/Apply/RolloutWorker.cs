namespace MkFw.Server.Agents.Apply;

/// <summary>Фон выкатки: опрос итогов и отправка порций. Состояние — в БД, переживает рестарт.</summary>
public sealed class RolloutWorker(
    IServiceScopeFactory scopeFactory,
    ILogger<RolloutWorker> logger) : BackgroundService
{
    private static readonly TimeSpan Interval = TimeSpan.FromSeconds(5);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await using var scope = scopeFactory.CreateAsyncScope();
                var progressor = scope.ServiceProvider.GetRequiredService<RolloutProgressor>();
                await progressor.TickAllAsync(stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                logger.LogWarning(ex, "Сбой шага выкатки");
            }

            try
            {
                await Task.Delay(Interval, stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
        }
    }
}
