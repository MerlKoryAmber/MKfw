using Microsoft.EntityFrameworkCore;
using MkFw.Server.Audit;
using MkFw.Server.Auth;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;
using MkFw.Server.Users;

namespace MkFw.Server.Agents.Apply;

public sealed class HostGroupService(
    MkFwDbContext db,
    IAuditService audit,
    EffectiveHostConfigService effective)
{
    public async Task<IReadOnlyList<HostGroupListItem>> ListAsync(CancellationToken ct = default)
    {
        var groups = await db.HostGroups.AsNoTracking()
            .Include(g => g.Members)
            .Include(g => g.Tags)
            .Include(g => g.PolicyAssignments)
            .OrderBy(g => g.Order)
            .ThenBy(g => g.Name)
            .ToListAsync(ct)
            .ConfigureAwait(false);

        var hosts = await db.Hosts.AsNoTracking().Include(h => h.Tags).WhereOpsParticipating().ToListAsync(ct)
            .ConfigureAwait(false);

        var result = new List<HostGroupListItem>();
        foreach (var g in groups)
        {
            var count = 0;
            foreach (var h in hosts)
            {
                var cfg = await effective.ResolveAsync(h, ct).ConfigureAwait(false);
                if (cfg.Groups.Any(x => x.GroupId == g.Id))
                {
                    count++;
                }
            }

            result.Add(new HostGroupListItem(
                g.Id, g.Name, g.Description, g.Order, count, g.PolicyAssignments.Count(a => a.Enabled)));
        }

        return result;
    }

    public async Task<HostGroupDetail?> GetAsync(Guid id, CancellationToken ct = default)
    {
        var g = await db.HostGroups.AsNoTracking()
            .Include(x => x.Members)
            .Include(x => x.Tags)
            .Include(x => x.PolicyAssignments).ThenInclude(a => a.Policy)
            .FirstOrDefaultAsync(x => x.Id == id, ct)
            .ConfigureAwait(false);
        if (g is null) return null;

        var hosts = await db.Hosts.AsNoTracking().Include(h => h.Tags).WhereOpsParticipating().ToListAsync(ct)
            .ConfigureAwait(false);
        var members = new List<HostGroupMemberView>();
        foreach (var h in hosts)
        {
            var cfg = await effective.ResolveAsync(h, ct).ConfigureAwait(false);
            var m = cfg.Groups.FirstOrDefault(x => x.GroupId == g.Id);
            if (m is not null)
            {
                members.Add(new HostGroupMemberView(h.Id, h.Hostname, string.Join(", ", m.ReasonsRu)));
            }
        }

        return new HostGroupDetail(
            g.Id, g.Name, g.Description, g.Order, g.OsFilter,
            g.Mode, g.InboundDefault, g.NetStatsOverride, g.HostRulesEnabled,
            g.Members.Select(m => m.HostId).ToList(),
            g.Tags.Select(t => t.TagDisplay).ToList(),
            g.PolicyAssignments.Where(a => a.Policy is not null)
                .Select(a => new PolicyRef(a.PolicyId, a.Policy!.Name, a.Enabled)).ToList(),
            members.OrderBy(x => x.Hostname, StringComparer.OrdinalIgnoreCase).ToList(),
            g.DriftAction, g.DriftOfflineAction);
    }

    public async Task<HostGroup> CreateAsync(
        HostGroupDraft draft,
        string actorLogin,
        UserRole actorRole,
        CancellationToken ct = default)
    {
        await ActorGuard.RequirePermissionAsync(db, actorLogin, actorRole, PanelPermissions.GroupsEdit, ct).ConfigureAwait(false);
        ValidateName(draft.Name);
        if (await db.HostGroups.AnyAsync(g => g.Name == draft.Name.Trim(), ct).ConfigureAwait(false))
        {
            throw new InvalidOperationException("Группа с таким именем уже есть.");
        }

        var maxOrder = await db.HostGroups.Select(g => (int?)g.Order).MaxAsync(ct).ConfigureAwait(false) ?? -1;
        var g = new HostGroup
        {
            Id = Guid.NewGuid(),
            Name = draft.Name.Trim(),
            Description = Truncate(draft.Description, 512),
            Order = draft.Order >= 0 ? draft.Order : maxOrder + 1,
            OsFilter = draft.OsFilter,
            Mode = draft.Mode,
            InboundDefault = draft.InboundDefault,
            NetStatsOverride = NormalizeNetStats(draft.NetStatsOverride),
            HostRulesEnabled = draft.HostRulesEnabled,
            DriftAction = draft.DriftAction,
            DriftOfflineAction = draft.DriftOfflineAction,
            CreatedAtUtc = DateTimeOffset.UtcNow,
            CreatedBy = actorLogin.Trim(),
        };
        ApplyMembership(g, draft);
        db.HostGroups.Add(g);
        await db.SaveChangesAsync(ct).ConfigureAwait(false);
        await audit.WriteAsync(actorLogin, AuditActions.HostGroupCreate, g.Name, after: g.Name, cancellationToken: ct)
            .ConfigureAwait(false);
        return g;
    }

    public async Task UpdateAsync(
        Guid id,
        HostGroupDraft draft,
        string actorLogin,
        UserRole actorRole,
        CancellationToken ct = default)
    {
        await ActorGuard.RequirePermissionAsync(db, actorLogin, actorRole, PanelPermissions.GroupsEdit, ct).ConfigureAwait(false);
        ValidateName(draft.Name);
        var g = await db.HostGroups
            .Include(x => x.Members)
            .Include(x => x.Tags)
            .FirstOrDefaultAsync(x => x.Id == id, ct)
            .ConfigureAwait(false)
            ?? throw new InvalidOperationException("Группа не найдена.");

        if (await db.HostGroups.AnyAsync(x => x.Name == draft.Name.Trim() && x.Id != id, ct).ConfigureAwait(false))
        {
            throw new InvalidOperationException("Группа с таким именем уже есть.");
        }

        var before = g.Name;
        g.Name = draft.Name.Trim();
        g.Description = Truncate(draft.Description, 512);
        g.Order = draft.Order;
        g.OsFilter = draft.OsFilter;
        g.Mode = draft.Mode;
        g.InboundDefault = draft.InboundDefault;
        g.NetStatsOverride = NormalizeNetStats(draft.NetStatsOverride);
        g.HostRulesEnabled = draft.HostRulesEnabled;
        g.DriftAction = draft.DriftAction;
        g.DriftOfflineAction = draft.DriftOfflineAction;
        g.UpdatedAtUtc = DateTimeOffset.UtcNow;
        g.UpdatedBy = actorLogin.Trim();
        db.HostGroupMembers.RemoveRange(g.Members);
        db.HostGroupTags.RemoveRange(g.Tags);
        g.Members.Clear();
        g.Tags.Clear();
        ApplyMembership(g, draft);
        await db.SaveChangesAsync(ct).ConfigureAwait(false);
        await audit.WriteAsync(actorLogin, AuditActions.HostGroupUpdate, g.Name, before: before, after: g.Name, cancellationToken: ct)
            .ConfigureAwait(false);
    }

    /// <summary>Добавить хосты вручную к уже имеющимся участникам группы.</summary>
    public async Task<HostGroupAddResult> AddHostsAsync(
        Guid id,
        IReadOnlyList<Guid> hostIds,
        string actorLogin,
        UserRole actorRole,
        CancellationToken ct = default)
    {
        await ActorGuard.RequirePermissionAsync(db, actorLogin, actorRole, PanelPermissions.GroupsEdit, ct).ConfigureAwait(false);
        var g = await db.HostGroups.AsNoTracking()
            .Include(x => x.Members)
            .Include(x => x.Tags)
            .FirstOrDefaultAsync(x => x.Id == id, ct)
            .ConfigureAwait(false)
            ?? throw new InvalidOperationException("Группа не найдена.");
        if (g.OsFilter is not null && g.Members.Count == 0 && g.Tags.Count == 0)
        {
            // такая группа берёт все хосты своей ОС; первый ручной участник сузил бы её до него одного
            throw new InvalidOperationException(
                $"Группа «{g.Name}» собирает все хосты по ОС. Добавление вручную убрало бы из неё остальные — измените группу в её карточке.");
        }

        var wanted = hostIds.Distinct().ToList();
        var hosts = await db.Hosts.AsNoTracking().Where(h => wanted.Contains(h.Id) && !h.IsRevoked)
            .Select(h => new { h.Id, h.OsFamily }).ToListAsync(ct).ConfigureAwait(false);
        var fit = hosts.Where(h => g.OsFilter is null || h.OsFamily == g.OsFilter).Select(h => h.Id).ToList();
        var add = fit.Except(g.Members.Select(m => m.HostId)).ToList();
        if (add.Count > 0)
        {
            var rows = add.Select(h => new HostGroupMember { HostGroupId = id, HostId = h }).ToList();
            db.HostGroupMembers.AddRange(rows);
            await db.SaveChangesAsync(ct).ConfigureAwait(false);
            // контекст живёт всю вкладку: иначе повторное добавление того же хоста упало бы на отслеживании
            rows.ForEach(r => db.Entry(r).State = EntityState.Detached);
            await audit.WriteAsync(actorLogin, AuditActions.HostGroupUpdate, g.Name, after: $"добавлено хостов: {add.Count}", cancellationToken: ct)
                .ConfigureAwait(false);
        }

        return new HostGroupAddResult(add.Count, fit.Count - add.Count, hosts.Count - fit.Count, wanted.Count - hosts.Count);
    }

    public async Task DeleteAsync(Guid id, string actorLogin, UserRole actorRole, CancellationToken ct = default)
    {
        await ActorGuard.RequirePermissionAsync(db, actorLogin, actorRole, PanelPermissions.GroupsEdit, ct).ConfigureAwait(false);
        var g = await db.HostGroups.FirstOrDefaultAsync(x => x.Id == id, ct).ConfigureAwait(false)
            ?? throw new InvalidOperationException("Группа не найдена.");
        var name = g.Name;
        db.HostGroups.Remove(g);
        await db.SaveChangesAsync(ct).ConfigureAwait(false);
        await audit.WriteAsync(actorLogin, AuditActions.HostGroupDelete, name, before: name, cancellationToken: ct)
            .ConfigureAwait(false);
    }

    public async Task MoveOrderAsync(
        Guid id,
        int delta,
        string actorLogin,
        UserRole actorRole,
        CancellationToken ct = default)
    {
        await ActorGuard.RequirePermissionAsync(db, actorLogin, actorRole, PanelPermissions.GroupsEdit, ct).ConfigureAwait(false);
        var groups = await db.HostGroups.OrderBy(g => g.Order).ThenBy(g => g.Name).ToListAsync(ct)
            .ConfigureAwait(false);
        var idx = groups.FindIndex(g => g.Id == id);
        if (idx < 0) throw new InvalidOperationException("Группа не найдена.");
        var newIdx = Math.Clamp(idx + delta, 0, groups.Count - 1);
        if (newIdx == idx) return;
        var item = groups[idx];
        groups.RemoveAt(idx);
        groups.Insert(newIdx, item);
        for (var i = 0; i < groups.Count; i++)
        {
            groups[i].Order = i;
        }

        await db.SaveChangesAsync(ct).ConfigureAwait(false);
        await audit.WriteAsync(actorLogin, AuditActions.HostGroupUpdate, item.Name, after: $"порядок {item.Order}", cancellationToken: ct)
            .ConfigureAwait(false);
    }

    private static void ApplyMembership(HostGroup g, HostGroupDraft draft)
    {
        foreach (var hostId in draft.StaticHostIds.Distinct())
        {
            g.Members.Add(new HostGroupMember { HostGroupId = g.Id, HostId = hostId });
        }

        foreach (var raw in draft.Tags)
        {
            if (!HostTag.TryCreate(Guid.Empty, raw, out var tag, out _) || tag is null) continue;
            if (g.Tags.Any(t => t.TagNormalized == tag.TagNormalized)) continue;
            g.Tags.Add(new HostGroupTag
            {
                HostGroupId = g.Id,
                TagNormalized = tag.TagNormalized,
                TagDisplay = tag.TagDisplay,
            });
        }
    }

    private static NetStatsOverride? NormalizeNetStats(NetStatsOverride? v) =>
        v is null or NetStatsOverride.Inherit ? null : v;

    private static void ValidateName(string? name)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            throw new ArgumentOutOfRangeException(null, "Укажите имя группы.");
        }

        if (name.Trim().Length > 128)
        {
            throw new ArgumentOutOfRangeException(null, "Имя группы длиннее 128 символов.");
        }
    }

    private static string? Truncate(string? v, int max) =>
        v is null ? null : v.Length <= max ? v : v[..max];
}

public sealed record HostGroupDraft(
    string Name,
    string? Description,
    int Order,
    OsFamily? OsFilter,
    HostMode? Mode,
    InboundDefault? InboundDefault,
    NetStatsOverride? NetStatsOverride,
    bool? HostRulesEnabled,
    IReadOnlyList<Guid> StaticHostIds,
    IReadOnlyList<string> Tags,
    DriftAction? DriftAction = null,
    DriftOfflineAction? DriftOfflineAction = null);

public sealed record HostGroupListItem(
    Guid Id, string Name, string? Description, int Order, int HostCount, int PolicyCount);

public sealed record HostGroupDetail(
    Guid Id, string Name, string? Description, int Order, OsFamily? OsFilter,
    HostMode? Mode, InboundDefault? InboundDefault, NetStatsOverride? NetStatsOverride, bool? HostRulesEnabled,
    IReadOnlyList<Guid> StaticHostIds, IReadOnlyList<string> Tags,
    IReadOnlyList<PolicyRef> Policies, IReadOnlyList<HostGroupMemberView> Members,
    DriftAction? DriftAction = null, DriftOfflineAction? DriftOfflineAction = null);

public sealed record HostGroupAddResult(int Added, int AlreadyIn, int OtherOs, int Skipped);

public sealed record HostGroupMemberView(Guid HostId, string Hostname, string ReasonsRu);

public sealed record PolicyRef(Guid Id, string Name, bool Enabled);
