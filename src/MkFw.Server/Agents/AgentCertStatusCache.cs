using System.Collections.Concurrent;
using Microsoft.EntityFrameworkCore;
using MkFw.Server.Data;

namespace MkFw.Server.Agents;

/// <summary>
/// Кэш действующих (не отозванных, в сроке) отпечатков клиентских сертификатов агентов.
/// Сбрасывается сразу при отзыве хоста/сертификата.
/// </summary>
public sealed class AgentCertStatusCache
{
    private readonly ConcurrentDictionary<string, Guid> _active = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _reloadLock = new();

    public void Upsert(string thumbprint, Guid hostId) =>
        _active[Normalize(thumbprint)] = hostId;

    public void Remove(string thumbprint) =>
        _active.TryRemove(Normalize(thumbprint), out _);

    public void RemoveHost(Guid hostId)
    {
        foreach (var pair in _active)
        {
            if (pair.Value == hostId)
            {
                _active.TryRemove(pair.Key, out _);
            }
        }
    }

    public bool TryGetHostId(string thumbprint, out Guid hostId) =>
        _active.TryGetValue(Normalize(thumbprint), out hostId);

    public void Reload(MkFwDbContext db)
    {
        lock (_reloadLock)
        {
            var now = DateTimeOffset.UtcNow;
            var rows = db.AgentCertificates.AsNoTracking()
                .Where(c => c.RevokedAtUtc == null
                            && c.NotBeforeUtc <= now
                            && c.NotAfterUtc >= now
                            && !c.Host.IsRevoked)
                .Select(c => new { c.Thumbprint, c.HostId })
                .ToList();

            _active.Clear();
            foreach (var row in rows)
            {
                _active[Normalize(row.Thumbprint)] = row.HostId;
            }
        }
    }

    private static string Normalize(string thumbprint) =>
        thumbprint.Replace(":", "", StringComparison.Ordinal).Trim().ToUpperInvariant();
}
