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
    private readonly ConcurrentDictionary<string, (Guid HostId, bool PendingReplacement)> _active =
        new(StringComparer.OrdinalIgnoreCase);
    private readonly object _reloadLock = new();

    public void Upsert(string thumbprint, Guid hostId, bool pendingReplacement = false) =>
        _active[Normalize(thumbprint)] = (hostId, pendingReplacement);

    public void Remove(string thumbprint) =>
        _active.TryRemove(Normalize(thumbprint), out _);

    public void RemoveHost(Guid hostId)
    {
        foreach (var pair in _active)
        {
            if (pair.Value.HostId == hostId)
            {
                _active.TryRemove(pair.Key, out _);
            }
        }
    }

    public bool TryGetHostId(string thumbprint, out Guid hostId)
    {
        if (_active.TryGetValue(Normalize(thumbprint), out var row))
        {
            hostId = row.HostId;
            return true;
        }

        hostId = default;
        return false;
    }

    public bool TryGet(string thumbprint, out Guid hostId, out bool pendingReplacement)
    {
        if (_active.TryGetValue(Normalize(thumbprint), out var row))
        {
            hostId = row.HostId;
            pendingReplacement = row.PendingReplacement;
            return true;
        }

        hostId = default;
        pendingReplacement = false;
        return false;
    }

    public void Reload(MkFwDbContext db)
    {
        lock (_reloadLock)
        {
            var now = DateTimeOffset.UtcNow;
            var rows = db.AgentCertificates.AsNoTracking()
                .Where(c => c.RevokedAtUtc == null
                            && c.NotBeforeUtc <= now
                            && c.NotAfterUtc >= now
                            && (!c.Host.IsRevoked || c.IsPendingReplacement))
                .Select(c => new { c.Thumbprint, c.HostId, c.IsPendingReplacement })
                .ToList();

            _active.Clear();
            foreach (var row in rows)
            {
                _active[Normalize(row.Thumbprint)] = (row.HostId, row.IsPendingReplacement);
            }
        }
    }

    private static string Normalize(string thumbprint) =>
        thumbprint.Replace(":", "", StringComparison.Ordinal).Trim().ToUpperInvariant();
}
