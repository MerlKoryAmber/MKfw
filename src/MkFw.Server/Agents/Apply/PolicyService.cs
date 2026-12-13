using Microsoft.EntityFrameworkCore;
using MkFw.Contracts.Apply;
using MkFw.Server.Audit;
using MkFw.Server.Auth;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;
using MkFw.Server.Users;

namespace MkFw.Server.Agents.Apply;

public sealed class PolicyService(
    MkFwDbContext db,
    IAuditService audit,
    EffectiveHostConfigService effective,
    HostApplyService apply)
{
    public async Task<IReadOnlyList<PolicyListItem>> ListAsync(CancellationToken ct = default)
    {
        var policies = await db.Policies.AsNoTracking()
            .Include(p => p.Rules)
            .Include(p => p.Assignments)
            .OrderBy(p => p.Name)
            .ToListAsync(ct)
            .ConfigureAwait(false);

        var result = new List<PolicyListItem>();
        foreach (var p in policies)
        {
            var diffs = await effective.DiffPolicyImpactAsync(p.Id, ct).ConfigureAwait(false);
            result.Add(new PolicyListItem(
                p.Id, p.Name, p.Description, p.Enabled, p.Version,
                p.Rules.Count, p.Assignments.Count(a => a.Enabled), diffs.Count,
                p.UpdatedAtUtc ?? p.CreatedAtUtc));
        }

        return result;
    }

    public async Task<PolicyDetail?> GetAsync(Guid id, CancellationToken ct = default)
    {
        var p = await db.Policies.AsNoTracking()
            .Include(x => x.Rules)
            .Include(x => x.Assignments).ThenInclude(a => a.HostGroup)
            .FirstOrDefaultAsync(x => x.Id == id, ct)
            .ConfigureAwait(false);
        if (p is null) return null;

        var diffs = await effective.DiffPolicyImpactAsync(id, ct).ConfigureAwait(false);
        return new PolicyDetail(
            p.Id, p.Name, p.Description, p.InboundDefault, p.Enabled, p.Version,
            p.UpdatedAtUtc ?? p.CreatedAtUtc,
            p.Rules.OrderBy(r => r.Order).ToList(),
            p.Assignments.Where(a => a.HostGroup is not null)
                .Select(a => new PolicyGroupRef(a.HostGroupId, a.HostGroup!.Name, a.Enabled))
                .ToList(),
            diffs);
    }

    public async Task<Policy> CreateAsync(
        string name,
        string? description,
        InboundDefault? inbound,
        string actorLogin,
        UserRole actorRole,
        CancellationToken ct = default)
    {
        await ActorGuard.RequirePermissionAsync(db, actorLogin, actorRole, PanelPermissions.PoliciesEdit, ct).ConfigureAwait(false);
        ValidateName(name);
        if (await db.Policies.AnyAsync(p => p.Name == name.Trim(), ct).ConfigureAwait(false))
        {
            throw new InvalidOperationException("Политика с таким именем уже есть.");
        }

        var p = new Policy
        {
            Id = Guid.NewGuid(),
            Name = name.Trim(),
            Description = Truncate(description, 512),
            InboundDefault = inbound,
            Enabled = true,
            Version = 1,
            CreatedAtUtc = DateTimeOffset.UtcNow,
            CreatedBy = actorLogin.Trim(),
        };
        db.Policies.Add(p);
        await db.SaveChangesAsync(ct).ConfigureAwait(false);
        await audit.WriteAsync(actorLogin, AuditActions.PolicyCreate, p.Name, after: p.Name, cancellationToken: ct)
            .ConfigureAwait(false);
        return p;
    }

    public async Task UpdateAsync(
        Guid id,
        string name,
        string? description,
        InboundDefault? inbound,
        bool enabled,
        string actorLogin,
        UserRole actorRole,
        CancellationToken ct = default)
    {
        await ActorGuard.RequirePermissionAsync(db, actorLogin, actorRole, PanelPermissions.PoliciesEdit, ct).ConfigureAwait(false);
        ValidateName(name);
        var p = await db.Policies.FirstOrDefaultAsync(x => x.Id == id, ct).ConfigureAwait(false)
            ?? throw new InvalidOperationException("Политика не найдена.");
        if (await db.Policies.AnyAsync(x => x.Name == name.Trim() && x.Id != id, ct).ConfigureAwait(false))
        {
            throw new InvalidOperationException("Политика с таким именем уже есть.");
        }

        var before = p.Name;
        p.Name = name.Trim();
        p.Description = Truncate(description, 512);
        p.InboundDefault = inbound;
        p.Enabled = enabled;
        p.Version += 1;
        p.UpdatedAtUtc = DateTimeOffset.UtcNow;
        p.UpdatedBy = actorLogin.Trim();
        await db.SaveChangesAsync(ct).ConfigureAwait(false);
        await audit.WriteAsync(actorLogin, AuditActions.PolicyUpdate, p.Name, before: before, after: $"версия {p.Version}", cancellationToken: ct)
            .ConfigureAwait(false);
    }

    public async Task DeleteAsync(Guid id, string actorLogin, UserRole actorRole, CancellationToken ct = default)
    {
        await ActorGuard.RequirePermissionAsync(db, actorLogin, actorRole, PanelPermissions.PoliciesEdit, ct).ConfigureAwait(false);
        var p = await db.Policies.FirstOrDefaultAsync(x => x.Id == id, ct).ConfigureAwait(false)
            ?? throw new InvalidOperationException("Политика не найдена.");
        var name = p.Name;
        db.Policies.Remove(p);
        await db.SaveChangesAsync(ct).ConfigureAwait(false);
        await audit.WriteAsync(actorLogin, AuditActions.PolicyDelete, name, before: name, cancellationToken: ct)
            .ConfigureAwait(false);
    }

    public async Task AddRuleAsync(
        Guid policyId,
        HostRuleDraft draft,
        string actorLogin,
        UserRole actorRole,
        CancellationToken ct = default)
    {
        await ActorGuard.RequirePermissionAsync(db, actorLogin, actorRole, PanelPermissions.PoliciesEdit, ct).ConfigureAwait(false);
        ValidateRuleDraft(draft);
        var p = await db.Policies.Include(x => x.Rules).FirstOrDefaultAsync(x => x.Id == policyId, ct)
            .ConfigureAwait(false)
            ?? throw new InvalidOperationException("Политика не найдена.");
        var maxOrder = p.Rules.Count == 0 ? -1 : p.Rules.Max(r => r.Order);
        var rule = MapRule(draft, policyId, draft.Order >= 0 ? draft.Order : maxOrder + 1);
        db.PolicyRules.Add(rule);
        p.Version += 1;
        p.UpdatedAtUtc = DateTimeOffset.UtcNow;
        p.UpdatedBy = actorLogin.Trim();
        await db.SaveChangesAsync(ct).ConfigureAwait(false);
        await audit.WriteAsync(actorLogin, AuditActions.PolicyUpdate, p.Name, after: $"добавлено правило {rule.Order}", cancellationToken: ct)
            .ConfigureAwait(false);
    }

    public async Task UpdateRuleAsync(
        Guid policyId,
        Guid ruleId,
        HostRuleDraft draft,
        string actorLogin,
        UserRole actorRole,
        CancellationToken ct = default)
    {
        await ActorGuard.RequirePermissionAsync(db, actorLogin, actorRole, PanelPermissions.PoliciesEdit, ct).ConfigureAwait(false);
        ValidateRuleDraft(draft);
        var rule = await db.PolicyRules.FirstOrDefaultAsync(r => r.Id == ruleId && r.PolicyId == policyId, ct)
            .ConfigureAwait(false)
            ?? throw new InvalidOperationException("Правило не найдено.");
        var p = await db.Policies.FirstAsync(x => x.Id == policyId, ct).ConfigureAwait(false);
        ApplyDraft(rule, draft);
        p.Version += 1;
        p.UpdatedAtUtc = DateTimeOffset.UtcNow;
        p.UpdatedBy = actorLogin.Trim();
        await db.SaveChangesAsync(ct).ConfigureAwait(false);
        await audit.WriteAsync(actorLogin, AuditActions.PolicyUpdate, p.Name, after: $"изменено правило {rule.Order}", cancellationToken: ct)
            .ConfigureAwait(false);
    }

    public async Task DeleteRuleAsync(
        Guid policyId,
        Guid ruleId,
        string actorLogin,
        UserRole actorRole,
        CancellationToken ct = default)
    {
        await ActorGuard.RequirePermissionAsync(db, actorLogin, actorRole, PanelPermissions.PoliciesEdit, ct).ConfigureAwait(false);
        var rule = await db.PolicyRules.FirstOrDefaultAsync(r => r.Id == ruleId && r.PolicyId == policyId, ct)
            .ConfigureAwait(false)
            ?? throw new InvalidOperationException("Правило не найдено.");
        var p = await db.Policies.FirstAsync(x => x.Id == policyId, ct).ConfigureAwait(false);
        db.PolicyRules.Remove(rule);
        p.Version += 1;
        p.UpdatedAtUtc = DateTimeOffset.UtcNow;
        p.UpdatedBy = actorLogin.Trim();
        await db.SaveChangesAsync(ct).ConfigureAwait(false);
        await audit.WriteAsync(actorLogin, AuditActions.PolicyUpdate, p.Name, after: "удалено правило", cancellationToken: ct)
            .ConfigureAwait(false);
    }

    public async Task SetAssignmentsAsync(
        Guid policyId,
        IReadOnlyList<(Guid GroupId, bool Enabled)> assignments,
        string actorLogin,
        UserRole actorRole,
        CancellationToken ct = default)
    {
        await ActorGuard.RequirePermissionAsync(db, actorLogin, actorRole, PanelPermissions.PoliciesEdit, ct).ConfigureAwait(false);
        var p = await db.Policies.Include(x => x.Assignments).FirstOrDefaultAsync(x => x.Id == policyId, ct)
            .ConfigureAwait(false)
            ?? throw new InvalidOperationException("Политика не найдена.");
        db.PolicyAssignments.RemoveRange(p.Assignments);
        foreach (var (groupId, enabled) in assignments.DistinctBy(a => a.GroupId))
        {
            if (!await db.HostGroups.AnyAsync(g => g.Id == groupId, ct).ConfigureAwait(false))
            {
                throw new InvalidOperationException("Группа не найдена.");
            }

            db.PolicyAssignments.Add(new PolicyAssignment
            {
                PolicyId = policyId,
                HostGroupId = groupId,
                Enabled = enabled,
            });
        }

        p.Version += 1;
        p.UpdatedAtUtc = DateTimeOffset.UtcNow;
        p.UpdatedBy = actorLogin.Trim();
        await db.SaveChangesAsync(ct).ConfigureAwait(false);
        await audit.WriteAsync(
                actorLogin,
                AuditActions.PolicyAssignmentChange,
                p.Name,
                after: $"групп: {assignments.Count}",
                cancellationToken: ct)
            .ConfigureAwait(false);
    }

    /// <summary>Выкатка с политики: только Enforce-хосты из затронутых.</summary>
    public async Task<int> ApplyToAffectedAsync(
        Guid policyId,
        string actorLogin,
        UserRole actorRole,
        CancellationToken ct = default)
    {
        await ActorGuard.RequirePermissionAsync(db, actorLogin, actorRole, PanelPermissions.ApplyRequest, ct).ConfigureAwait(false);
        var p = await db.Policies.AsNoTracking().FirstOrDefaultAsync(x => x.Id == policyId, ct)
            .ConfigureAwait(false)
            ?? throw new InvalidOperationException("Политика не найдена.");
        var diffs = await effective.DiffPolicyImpactAsync(policyId, ct).ConfigureAwait(false);
        var targets = diffs.Where(d => d.WillApply).ToList();
        await audit.WriteAsync(
                actorLogin,
                AuditActions.PolicyApplyBatch,
                p.Name,
                after: $"Применить на {targets.Count} хостов (политика «{p.Name}»)",
                cancellationToken: ct)
            .ConfigureAwait(false);

        var ok = 0;
        var policyName = p.Name;
        foreach (var d in targets)
        {
            await apply.RequestApplyAsync(
                    d.HostId,
                    actorLogin,
                    actorRole,
                    ct,
                    v => $"Запрошено применение версии {v} (по политике «{policyName}»)")
                .ConfigureAwait(false);
            ok++;
        }

        return ok;
    }

    private void ValidateRuleDraft(HostRuleDraft draft)
    {
        ArgumentNullException.ThrowIfNull(draft);
        if (draft.Direction == RuleDirection.Out)
        {
            throw new ArgumentOutOfRangeException(null, "Исходящие правила пока недоступны.");
        }

        if (draft.ServiceObjectId is not null && draft.AddressObjectId is not null
            && !string.IsNullOrWhiteSpace(draft.Ports)
            && !string.IsNullOrWhiteSpace(draft.RemoteAddresses))
        {
            // объекты и ручные значения: объекты имеют приоритет при развёртке
        }

        if (draft.ServiceObjectId is null)
        {
            PortList.ValidateOrThrow(draft.Ports, "Порты");
            if (draft.Protocol is RuleProtocol.Tcp or RuleProtocol.Udp
                && string.IsNullOrWhiteSpace(draft.Ports))
            {
                throw new ArgumentOutOfRangeException(null, "Для TCP/UDP укажите порты или объект-сервис.");
            }
        }

        if (draft.AddressObjectId is null
            && !string.IsNullOrWhiteSpace(draft.RemoteAddresses)
            && !CidrList.TryParse(draft.RemoteAddresses, out _, out var err))
        {
            throw new ArgumentOutOfRangeException(null, err);
        }
    }

    private static PolicyRule MapRule(HostRuleDraft draft, Guid policyId, int order)
    {
        var rule = new PolicyRule
        {
            Id = Guid.NewGuid(),
            PolicyId = policyId,
            Order = order,
        };
        ApplyDraft(rule, draft);
        return rule;
    }

    private static void ApplyDraft(PolicyRule rule, HostRuleDraft draft)
    {
        rule.Order = draft.Order >= 0 ? draft.Order : rule.Order;
        rule.Direction = draft.Direction == RuleDirection.Out ? HostRuleDirection.Out : HostRuleDirection.In;
        rule.Action = draft.Action == RuleAction.Deny ? HostRuleAction.Deny : HostRuleAction.Allow;
        rule.Protocol = draft.Protocol switch
        {
            RuleProtocol.Udp => HostRuleProtocol.Udp,
            RuleProtocol.Icmp => HostRuleProtocol.Icmp,
            RuleProtocol.Any => HostRuleProtocol.Any,
            _ => HostRuleProtocol.Tcp,
        };
        rule.ServiceObjectId = draft.ServiceObjectId;
        rule.AddressObjectId = draft.AddressObjectId;
        rule.Ports = draft.ServiceObjectId is null ? (draft.Ports?.Trim() ?? "") : "";
        rule.RemoteAddresses = draft.AddressObjectId is null ? (draft.RemoteAddresses?.Trim() ?? "") : "";
        rule.Comment = Truncate(draft.Comment, 512);
        rule.Enabled = draft.Enabled;
    }

    private static void ValidateName(string? name)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            throw new ArgumentOutOfRangeException(null, "Укажите имя политики.");
        }

        if (name.Trim().Length > 128)
        {
            throw new ArgumentOutOfRangeException(null, "Имя политики длиннее 128 символов.");
        }
    }

    private static string? Truncate(string? v, int max) =>
        v is null ? null : v.Length <= max ? v : v[..max];
}

public sealed record PolicyListItem(
    Guid Id, string Name, string? Description, bool Enabled, long Version,
    int RuleCount, int GroupCount, int HostCount, DateTimeOffset ChangedAtUtc);

public sealed record PolicyDetail(
    Guid Id, string Name, string? Description, InboundDefault? InboundDefault, bool Enabled, long Version,
    DateTimeOffset ChangedAtUtc,
    IReadOnlyList<PolicyRule> Rules,
    IReadOnlyList<PolicyGroupRef> Groups,
    IReadOnlyList<AffectedHostDiff> AffectedHosts);

public sealed record PolicyGroupRef(Guid GroupId, string GroupName, bool Enabled);
