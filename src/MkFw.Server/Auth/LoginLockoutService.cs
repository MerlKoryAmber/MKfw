using System.Collections.Concurrent;
using MkFw.Server.Settings;

namespace MkFw.Server.Auth;

/// <summary>
/// Счётчик неудачных входов: жёсткая блокировка по паре логин+IP и по IP;
/// глобально по логину — только растущая задержка (до ~5 с), без запрета.
/// </summary>
public interface ILoginLockoutService
{
    Task<LoginLockoutState> CheckAsync(string normalizedLogin, string? sourceIp, CancellationToken cancellationToken = default);

    Task<LoginLockoutState> RecordFailureAsync(string normalizedLogin, string? sourceIp, CancellationToken cancellationToken = default);

    Task RecordSuccessAsync(string normalizedLogin, string? sourceIp, CancellationToken cancellationToken = default);
}

public sealed record LoginLockoutState
{
    public bool IsLocked { get; init; }

    public DateTimeOffset? LockedUntilUtc { get; init; }

    /// <summary>«pair» | «ip» | null.</summary>
    public string? LockedBy { get; init; }

    /// <summary>Задержка перед ответом (глобальный счётчик по логину), мс.</summary>
    public int DelayMilliseconds { get; init; }
}

public sealed class LoginLockoutService(IServiceScopeFactory scopeFactory) : ILoginLockoutService
{
    public const int MaxEntries = 10_000;
    public const int MaxDelayMilliseconds = 5_000;

    private readonly ConcurrentDictionary<string, AttemptWindow> _entries = new(StringComparer.Ordinal);
    private readonly object _pruneGate = new();
    private DateTimeOffset _lastPruneUtc = DateTimeOffset.MinValue;

    public async Task<LoginLockoutState> CheckAsync(
        string normalizedLogin,
        string? sourceIp,
        CancellationToken cancellationToken = default)
    {
        PruneIfNeeded();
        var now = DateTimeOffset.UtcNow;
        var login = NormalizeLogin(normalizedLogin);

        if (!string.IsNullOrWhiteSpace(sourceIp))
        {
            var pairKey = PairKey(login, sourceIp);
            if (IsLocked(pairKey, now, out var untilPair))
            {
                return new LoginLockoutState
                {
                    IsLocked = true,
                    LockedUntilUtc = untilPair,
                    LockedBy = "pair",
                    DelayMilliseconds = DelayFor(SlowKey(login), now),
                };
            }

            var ipKey = IpKey(sourceIp);
            if (IsLocked(ipKey, now, out var untilIp))
            {
                return new LoginLockoutState
                {
                    IsLocked = true,
                    LockedUntilUtc = untilIp,
                    LockedBy = "ip",
                    DelayMilliseconds = DelayFor(SlowKey(login), now),
                };
            }
        }

        await Task.CompletedTask.ConfigureAwait(false);
        return new LoginLockoutState
        {
            IsLocked = false,
            DelayMilliseconds = DelayFor(SlowKey(login), now),
        };
    }

    public async Task<LoginLockoutState> RecordFailureAsync(
        string normalizedLogin,
        string? sourceIp,
        CancellationToken cancellationToken = default)
    {
        PruneIfNeeded();
        var (maxFailed, lockoutMinutes) = await GetLimitsAsync(cancellationToken).ConfigureAwait(false);
        var login = NormalizeLogin(normalizedLogin);
        var now = DateTimeOffset.UtcNow;

        // Глобально по логину — только замедление, без блокировки.
        BumpFailures(SlowKey(login), maxFailed: int.MaxValue, lockoutMinutes: 0, lockOnThreshold: false);

        LoginLockoutState? pairResult = null;
        LoginLockoutState? ipResult = null;
        if (!string.IsNullOrWhiteSpace(sourceIp))
        {
            pairResult = BumpFailures(PairKey(login, sourceIp), maxFailed, lockoutMinutes, lockOnThreshold: true);
            ipResult = BumpFailures(IpKey(sourceIp), maxFailed, lockoutMinutes, lockOnThreshold: true);
        }

        var delay = DelayFor(SlowKey(login), now);

        if (pairResult is { IsLocked: true })
        {
            return pairResult with { LockedBy = "pair", DelayMilliseconds = delay };
        }

        if (ipResult is { IsLocked: true })
        {
            return ipResult with { LockedBy = "ip", DelayMilliseconds = delay };
        }

        return new LoginLockoutState { IsLocked = false, DelayMilliseconds = delay };
    }

    public Task RecordSuccessAsync(string normalizedLogin, string? sourceIp, CancellationToken cancellationToken = default)
    {
        var login = NormalizeLogin(normalizedLogin);
        _entries.TryRemove(SlowKey(login), out _);
        if (!string.IsNullOrWhiteSpace(sourceIp))
        {
            // Только пара логин+IP этой учётки — счётчик IP не трогаем.
            _entries.TryRemove(PairKey(login, sourceIp), out _);
        }

        return Task.CompletedTask;
    }

    private async Task<(int MaxFailed, int LockoutMinutes)> GetLimitsAsync(CancellationToken cancellationToken)
    {
        await using var scope = scopeFactory.CreateAsyncScope();
        var settings = scope.ServiceProvider.GetRequiredService<ISettingsService>();
        var maxFailed = await settings.GetIntAsync(SettingRegistry.PanelLoginMaxFailedKey, cancellationToken)
            .ConfigureAwait(false);
        var lockoutMinutes = await settings.GetIntAsync(SettingRegistry.PanelLoginLockoutMinutesKey, cancellationToken)
            .ConfigureAwait(false);
        return (maxFailed, lockoutMinutes);
    }

    private bool IsLocked(string key, DateTimeOffset now, out DateTimeOffset? until)
    {
        until = null;
        if (!_entries.TryGetValue(key, out var window))
        {
            return false;
        }

        lock (window)
        {
            if (window.LockedUntilUtc is not null && window.LockedUntilUtc > now)
            {
                until = window.LockedUntilUtc;
                return true;
            }

            if (window.LockedUntilUtc is not null && window.LockedUntilUtc <= now)
            {
                window.LockedUntilUtc = null;
                window.FailedAttempts = 0;
                window.LastTouchUtc = now;
            }

            return false;
        }
    }

    private LoginLockoutState BumpFailures(string key, int maxFailed, int lockoutMinutes, bool lockOnThreshold)
    {
        EnsureCapacity();
        var window = _entries.GetOrAdd(key, _ => new AttemptWindow());
        lock (window)
        {
            var now = DateTimeOffset.UtcNow;
            window.LastTouchUtc = now;
            if (window.LockedUntilUtc is not null && window.LockedUntilUtc > now)
            {
                return new LoginLockoutState { IsLocked = true, LockedUntilUtc = window.LockedUntilUtc };
            }

            if (window.LockedUntilUtc is not null && window.LockedUntilUtc <= now)
            {
                window.LockedUntilUtc = null;
                window.FailedAttempts = 0;
            }

            window.FailedAttempts += 1;
            if (lockOnThreshold && window.FailedAttempts >= maxFailed)
            {
                window.LockedUntilUtc = now.AddMinutes(lockoutMinutes);
                window.FailedAttempts = 0;
                return new LoginLockoutState { IsLocked = true, LockedUntilUtc = window.LockedUntilUtc };
            }

            return new LoginLockoutState { IsLocked = false };
        }
    }

    private int DelayFor(string slowKey, DateTimeOffset now)
    {
        if (!_entries.TryGetValue(slowKey, out var window))
        {
            return 0;
        }

        int failures;
        lock (window)
        {
            if (window.LockedUntilUtc is not null && window.LockedUntilUtc <= now)
            {
                window.LockedUntilUtc = null;
                window.FailedAttempts = 0;
            }

            failures = window.FailedAttempts;
        }

        if (failures <= 0)
        {
            return 0;
        }

        // 0 → 250 → 500 → … до 5000 мс
        var ms = failures * 250;
        return Math.Min(MaxDelayMilliseconds, ms);
    }

    private void PruneIfNeeded()
    {
        var now = DateTimeOffset.UtcNow;
        if (now - _lastPruneUtc < TimeSpan.FromMinutes(1) && _entries.Count <= MaxEntries)
        {
            return;
        }

        lock (_pruneGate)
        {
            if (now - _lastPruneUtc < TimeSpan.FromMinutes(1) && _entries.Count <= MaxEntries)
            {
                return;
            }

            _lastPruneUtc = now;
            var windowMinutes = 30;
            try
            {
                // окно хранения ≈ max(lockout, 30) — без sync DB; константа достаточна
                windowMinutes = Math.Max(30, SettingRegistry.PanelLoginLockoutMinutesDefault);
            }
            catch
            {
                // ignore
            }

            var cutoff = now.AddMinutes(-windowMinutes);
            foreach (var kv in _entries)
            {
                lock (kv.Value)
                {
                    var activeLock = kv.Value.LockedUntilUtc is not null && kv.Value.LockedUntilUtc > now;
                    if (!activeLock && kv.Value.LastTouchUtc < cutoff)
                    {
                        _entries.TryRemove(kv.Key, out _);
                    }
                }
            }

            EnsureCapacity();
        }
    }

    private void EnsureCapacity()
    {
        while (_entries.Count > MaxEntries)
        {
            string? oldestKey = null;
            var oldestTouch = DateTimeOffset.MaxValue;
            foreach (var kv in _entries)
            {
                DateTimeOffset touch;
                lock (kv.Value)
                {
                    touch = kv.Value.LastTouchUtc;
                }

                if (touch < oldestTouch)
                {
                    oldestTouch = touch;
                    oldestKey = kv.Key;
                }
            }

            if (oldestKey is null || !_entries.TryRemove(oldestKey, out _))
            {
                break;
            }
        }
    }

    internal static string NormalizeLogin(string normalizedLogin) => normalizedLogin.Trim().ToLowerInvariant();

    internal static string PairKey(string login, string ip) => "pair:" + NormalizeLogin(login) + ":" + ip.Trim();

    internal static string IpKey(string ip) => "ip:" + ip.Trim();

    internal static string SlowKey(string login) => "slow:" + NormalizeLogin(login);

    // Совместимость со старыми тестами/вызовами
    internal static string LoginKey(string normalizedLogin) => SlowKey(normalizedLogin);

    private sealed class AttemptWindow
    {
        public int FailedAttempts { get; set; }

        public DateTimeOffset? LockedUntilUtc { get; set; }

        public DateTimeOffset LastTouchUtc { get; set; } = DateTimeOffset.UtcNow;
    }
}
