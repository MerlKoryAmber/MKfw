using System.Collections.Concurrent;

namespace MkFw.Server.Agents;

/// <summary>Скользящее окно: регистраций в минуту с одного адреса. Пустые окна удаляются (аудит 1b, M8).</summary>
public sealed class EnrollRateLimiter
{
    private const long WindowMs = 60_000;
    private const int CleanupThreshold = 1024;
    private readonly ConcurrentDictionary<string, Queue<long>> _windows = new(StringComparer.Ordinal);

    public bool TryAcquire(string clientKey, int limitPerMinute)
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        if (_windows.Count > CleanupThreshold)
        {
            Cleanup(now);
        }

        var window = _windows.GetOrAdd(clientKey, _ => new Queue<long>());
        lock (window)
        {
            Trim(window, now);
            if (window.Count >= limitPerMinute)
            {
                return false;
            }

            window.Enqueue(now);
            return true;
        }
    }

    public int TrackedAddresses => _windows.Count;

    private void Cleanup(long now)
    {
        foreach (var (key, window) in _windows)
        {
            lock (window)
            {
                Trim(window, now);
                if (window.Count == 0)
                {
                    _windows.TryRemove(new KeyValuePair<string, Queue<long>>(key, window));
                }
            }
        }
    }

    private static void Trim(Queue<long> window, long now)
    {
        while (window.Count > 0 && now - window.Peek() > WindowMs)
        {
            window.Dequeue();
        }
    }
}