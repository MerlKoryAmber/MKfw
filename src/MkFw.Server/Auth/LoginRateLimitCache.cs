using MkFw.Server.Settings;

namespace MkFw.Server.Auth;

/// <summary>
/// Кэш лимита POST /login на минуту — без синхронного ожидания async в RateLimiter.
/// </summary>
public sealed class LoginRateLimitCache(IServiceScopeFactory scopeFactory)
{
    private int _limit = SettingRegistry.PanelLoginRatePerMinuteDefault;
    private long _nextRefreshTicks = 0;
    private int _refreshing;

    public int GetLimit()
    {
        var nowTicks = DateTimeOffset.UtcNow.UtcTicks;
        if (nowTicks >= Volatile.Read(ref _nextRefreshTicks)
            && Interlocked.CompareExchange(ref _refreshing, 1, 0) == 0)
        {
            _ = RefreshAsync();
        }

        return Math.Clamp(Volatile.Read(ref _limit), 1, 120);
    }

    private async Task RefreshAsync()
    {
        try
        {
            await using var scope = scopeFactory.CreateAsyncScope();
            var settings = scope.ServiceProvider.GetRequiredService<ISettingsService>();
            var value = await settings.GetIntAsync(SettingRegistry.PanelLoginRatePerMinuteKey).ConfigureAwait(false);
            Volatile.Write(ref _limit, Math.Clamp(value, 1, 120));
            Volatile.Write(ref _nextRefreshTicks, DateTimeOffset.UtcNow.AddMinutes(1).UtcTicks);
        }
        catch
        {
            Volatile.Write(ref _nextRefreshTicks, DateTimeOffset.UtcNow.AddSeconds(15).UtcTicks);
        }
        finally
        {
            Interlocked.Exchange(ref _refreshing, 0);
        }
    }
}
