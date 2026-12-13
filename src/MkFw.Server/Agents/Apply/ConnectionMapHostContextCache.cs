using System.Collections.Concurrent;

namespace MkFw.Server.Agents.Apply;

/// <summary>Короткий кэш контекстов хоста для карты (≤30 с). Настройка в панели не нужна.</summary>
public sealed class ConnectionMapHostContextCache
{
    public static readonly TimeSpan Ttl = TimeSpan.FromSeconds(30);

    private readonly ConcurrentDictionary<string, Entry> _entries = new(StringComparer.Ordinal);

    public bool TryGet(string key, out ConnectionMapHostContext? ctx)
    {
        ctx = null;
        if (!_entries.TryGetValue(key, out var e))
        {
            return false;
        }

        if (DateTimeOffset.UtcNow - e.StoredUtc > Ttl)
        {
            _entries.TryRemove(key, out _);
            return false;
        }

        ctx = e.Context;
        return true;
    }

    public void Set(string key, ConnectionMapHostContext ctx) =>
        _entries[key] = new Entry(ctx, DateTimeOffset.UtcNow);

    public void InvalidateHost(Guid hostId)
    {
        var prefix = hostId.ToString("D") + "|";
        foreach (var key in _entries.Keys)
        {
            if (key.StartsWith(prefix, StringComparison.Ordinal))
            {
                _entries.TryRemove(key, out _);
            }
        }
    }

    public static string Key(Guid hostId, long desiredVersion, long appliedVersion, string cfgFingerprint) =>
        $"{hostId:D}|{desiredVersion}|{appliedVersion}|{cfgFingerprint}";

    private sealed record Entry(ConnectionMapHostContext Context, DateTimeOffset StoredUtc);
}
