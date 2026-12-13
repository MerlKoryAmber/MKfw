using Microsoft.EntityFrameworkCore;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;
using HostEntity = MkFw.Server.Data.Entities.Host;

namespace MkFw.Server.Agents.Apply;

/// <summary>Членство хоста в группах (статика ∪ теги ∪ ОС) — отдельно от переопределений.</summary>
public sealed class HostGroupMembershipService(MkFwDbContext db)
{
    public async Task<IReadOnlyList<HostGroupMembership>> ResolveAsync(
        HostEntity host,
        CancellationToken ct = default)
    {
        var tags = host.Tags?.Select(t => t.TagNormalized).ToHashSet(StringComparer.Ordinal)
                   ?? (await db.HostTags.AsNoTracking()
                       .Where(t => t.HostId == host.Id)
                       .Select(t => t.TagNormalized)
                       .ToListAsync(ct)
                       .ConfigureAwait(false)).ToHashSet(StringComparer.Ordinal);

        var allGroups = await db.HostGroups.AsNoTracking()
            .Include(g => g.Members)
            .Include(g => g.Tags)
            .Include(g => g.PolicyAssignments)
            .ThenInclude(a => a.Policy!)
            .ThenInclude(p => p!.Rules)
            .OrderBy(g => g.Order)
            .ToListAsync(ct)
            .ConfigureAwait(false);

        var list = new List<HostGroupMembership>();
        foreach (var g in allGroups)
        {
            if (g.OsFilter is not null && g.OsFilter != host.OsFamily)
            {
                continue;
            }

            var reasons = new List<string>();
            if (g.Members.Any(m => m.HostId == host.Id))
            {
                reasons.Add("вручную");
            }

            foreach (var gt in g.Tags)
            {
                if (tags.Contains(gt.TagNormalized))
                {
                    reasons.Add($"тег {gt.TagDisplay}");
                }
            }

            if (g.Members.Count == 0 && g.Tags.Count == 0 && g.OsFilter is not null)
            {
                reasons.Add(g.OsFilter == OsFamily.Windows ? "ОС Windows" : "ОС Linux");
            }

            if (reasons.Count > 0)
            {
                list.Add(new HostGroupMembership(g, reasons));
            }
        }

        return list;
    }
}

public sealed record HostGroupMembership(HostGroup Group, List<string> ReasonsRu);
