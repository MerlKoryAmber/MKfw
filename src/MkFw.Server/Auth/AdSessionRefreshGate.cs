using System.Collections.Concurrent;

namespace MkFw.Server.Auth;

/// <summary>Интервал перепроверки AD-роли в HTTP OnValidatePrincipal (как у Blazor — раз в минуту, не на каждый запрос).</summary>
public sealed class AdSessionRefreshGate
{
    public static readonly TimeSpan Interval = TimeSpan.FromMinutes(1);

    private readonly ConcurrentDictionary<Guid, DateTimeOffset> _lastRefreshUtc = new();

    public bool ShouldRefresh(Guid userId)
    {
        var now = DateTimeOffset.UtcNow;
        if (_lastRefreshUtc.TryGetValue(userId, out var last) && now - last < Interval)
        {
            return false;
        }

        _lastRefreshUtc[userId] = now;
        return true;
    }

    public void Forget(Guid userId) => _lastRefreshUtc.TryRemove(userId, out _);
}
