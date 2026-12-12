using System.Collections.Concurrent;

namespace MkFw.Server.Agents;

/// <summary>Отметки «на связи» в памяти; в БД — пачкой через LastSeenFlushWorker.</summary>
public sealed class LastSeenStore
{
    private readonly ConcurrentDictionary<Guid, DateTimeOffset> _lastSeen = new();

    public void Touch(Guid hostId, DateTimeOffset atUtc) =>
        _lastSeen.AddOrUpdate(hostId, atUtc, (_, prev) => atUtc > prev ? atUtc : prev);

    public DateTimeOffset? Get(Guid hostId) =>
        _lastSeen.TryGetValue(hostId, out var at) ? at : null;

    public IReadOnlyDictionary<Guid, DateTimeOffset> SnapshotAndClear()
    {
        var copy = new Dictionary<Guid, DateTimeOffset>();
        foreach (var key in _lastSeen.Keys.ToArray())
        {
            if (_lastSeen.TryRemove(key, out var at))
            {
                copy[key] = at;
            }
        }

        return copy;
    }

    public IReadOnlyDictionary<Guid, DateTimeOffset> PeekAll() =>
        _lastSeen.ToDictionary(x => x.Key, x => x.Value);
}
