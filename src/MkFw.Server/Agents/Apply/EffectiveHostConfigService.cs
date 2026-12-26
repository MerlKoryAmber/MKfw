using Microsoft.EntityFrameworkCore;
using MkFw.Contracts.Apply;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;
using MkFw.Server.Settings;
using HostEntity = MkFw.Server.Data.Entities.Host;

namespace MkFw.Server.Agents.Apply;

public sealed class EffectiveHostConfigService(
    MkFwDbContext db,
    ISettingsService settings,
    HostGroupMembershipService memberships)
{
    public async Task<EffectiveHostConfig> ResolveAsync(Guid hostId, CancellationToken ct = default)
    {
        var host = await db.Hosts.AsNoTracking()
            .Include(h => h.Tags)
            .FirstOrDefaultAsync(h => h.Id == hostId, ct)
            .ConfigureAwait(false)
            ?? throw new InvalidOperationException("Хост не найден.");

        return await ResolveAsync(host, ct).ConfigureAwait(false);
    }

    public async Task<EffectiveHostConfig> ResolveAsync(HostEntity host, CancellationToken ct = default)
    {
        var allGroups = await memberships.LoadGroupsAsync(ct).ConfigureAwait(false);
        var objects = await db.NetObjects.AsNoTracking().ToDictionaryAsync(o => o.Id, ct).ConfigureAwait(false);
        var hostRules = await db.HostRules.AsNoTracking()
            .Where(r => r.HostId == host.Id && r.Enabled)
            .OrderBy(r => r.Order)
            .ToListAsync(ct)
            .ConfigureAwait(false);
        return await ResolveCoreAsync(host, allGroups, objects, hostRules, ct).ConfigureAwait(false);
    }

    /// <summary>Батч для карты: группы и объекты — один раз; правила хостов — одним запросом.</summary>
    public async Task<Dictionary<Guid, EffectiveHostConfig>> ResolveManyAsync(
        IReadOnlyList<HostEntity> hosts,
        CancellationToken ct = default)
    {
        var result = new Dictionary<Guid, EffectiveHostConfig>();
        if (hosts.Count == 0)
        {
            return result;
        }

        var allGroups = await memberships.LoadGroupsAsync(ct).ConfigureAwait(false);
        var objects = await db.NetObjects.AsNoTracking().ToDictionaryAsync(o => o.Id, ct).ConfigureAwait(false);
        var hostIds = hosts.Select(h => h.Id).ToList();
        var allHostRules = await db.HostRules.AsNoTracking()
            .Where(r => hostIds.Contains(r.HostId) && r.Enabled)
            .OrderBy(r => r.Order)
            .ToListAsync(ct)
            .ConfigureAwait(false);
        var rulesByHost = allHostRules.GroupBy(r => r.HostId)
            .ToDictionary(g => g.Key, g => (IReadOnlyList<HostRule>)g.ToList());

        // Глобальные настройки — один раз на батч (иначе N×GetBool).
        var globals = await LoadGlobalsAsync(ct).ConfigureAwait(false);

        foreach (var host in hosts)
        {
            rulesByHost.TryGetValue(host.Id, out var hrs);
            hrs ??= Array.Empty<HostRule>();
            result[host.Id] = ResolveCore(host, allGroups, objects, hrs, globals);
        }

        return result;
    }

    private async Task<EffectiveHostConfig> ResolveCoreAsync(
        HostEntity host,
        IReadOnlyList<HostGroup> allGroups,
        IReadOnlyDictionary<Guid, NetObject> objects,
        IReadOnlyList<HostRule> hostRules,
        CancellationToken ct) =>
        ResolveCore(host, allGroups, objects, hostRules, await LoadGlobalsAsync(ct).ConfigureAwait(false));

    private async Task<ResolveGlobals> LoadGlobalsAsync(CancellationToken ct) => new(
        await settings.GetBoolAsync(SettingRegistry.NetStatsEnabledKey, ct).ConfigureAwait(false),
        await settings.GetBoolAsync(SettingRegistry.PolicyHostRulesEnabledKey, ct).ConfigureAwait(false),
        Enum.Parse<DriftAction>(await settings.GetStringAsync(SettingRegistry.DriftActionKey, ct).ConfigureAwait(false)),
        Enum.Parse<DriftOfflineAction>(await settings.GetStringAsync(SettingRegistry.DriftOfflineActionKey, ct).ConfigureAwait(false)));

    private EffectiveHostConfig ResolveCore(
        HostEntity host,
        IReadOnlyList<HostGroup> allGroups,
        IReadOnlyDictionary<Guid, NetObject> objects,
        IReadOnlyList<HostRule> hostRules,
        ResolveGlobals globals)
    {
        var membershipList = memberships.ResolveFrom(host, allGroups);
        var groups = membershipList
            .OrderBy(m => m.Group.Order)
            .ThenBy(m => m.Group.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();

        var (mode, modeSrc) = ResolveMode(host, groups);
        var (inbound, inboundSrc) = ResolveInbound(host, groups);
        var (netOn, netSrc) = ResolveNetStats(host, groups, globals.NetStatsGlobal);
        var (hostRulesOn, hostRulesSrc) = ResolveHostRulesEnabled(groups, globals.HostRulesGlobal);

        var (drift, driftSrc) = ResolveNullable(host.DriftAction, groups, g => g.DriftAction, globals.Drift);
        var (driftOffline, driftOfflineSrc) =
            ResolveNullable(host.DriftOfflineAction, groups, g => g.DriftOfflineAction, globals.DriftOffline);

        var rules = BuildRulesFrom(host, groups, hostRulesOn, objects, hostRules);

        return new EffectiveHostConfig
        {
            HostId = host.Id,
            Mode = mode,
            ModeSourceRu = modeSrc,
            InboundDefault = inbound,
            InboundDefaultSourceRu = inboundSrc,
            NetStatsEnabled = netOn,
            NetStatsSourceRu = netSrc,
            HostRulesEnabled = hostRulesOn,
            HostRulesEnabledSourceRu = hostRulesSrc,
            DriftAction = drift,
            DriftActionSourceRu = driftSrc,
            DriftOfflineAction = driftOffline,
            DriftOfflineActionSourceRu = driftOfflineSrc,
            Groups = groups.Select(g => new HostGroupMembershipInfo
            {
                GroupId = g.Group.Id,
                GroupName = g.Group.Name,
                Order = g.Group.Order,
                ReasonsRu = g.ReasonsRu,
            }).ToList(),
            Rules = rules,
        };
    }

    private readonly record struct ResolveGlobals(
        bool NetStatsGlobal, bool HostRulesGlobal, DriftAction Drift, DriftOfflineAction DriftOffline);

    public async Task<IReadOnlyList<AffectedHostDiff>> DiffPolicyImpactAsync(
        Guid policyId,
        CancellationToken ct = default)
    {
        var policy = await db.Policies.AsNoTracking()
            .Include(p => p.Assignments)
            .FirstOrDefaultAsync(p => p.Id == policyId, ct)
            .ConfigureAwait(false)
            ?? throw new InvalidOperationException("Политика не найдена.");

        var groupIds = policy.Assignments.Where(a => a.Enabled).Select(a => a.HostGroupId).ToHashSet();
        if (groupIds.Count == 0)
        {
            return [];
        }

        var hosts = await db.Hosts.AsNoTracking()
            .Include(h => h.Tags)
            .WhereOpsParticipating()
            .ToListAsync(ct)
            .ConfigureAwait(false);

        var result = new List<AffectedHostDiff>();
        foreach (var host in hosts)
        {
            var hostMemberships = await memberships.ResolveAsync(host, ct).ConfigureAwait(false);
            var hit = hostMemberships.FirstOrDefault(m => groupIds.Contains(m.Group.Id));
            if (hit is null)
            {
                continue;
            }

            var withPolicy = await ResolveAsync(host, ct).ConfigureAwait(false);
            var withoutFp = await FingerprintsWithoutPolicyAsync(host, policyId, ct).ConfigureAwait(false);
            var withFp = withPolicy.Rules.Select(r => r.Fingerprint).ToHashSet(StringComparer.Ordinal);
            var added = withFp.Count(f => !withoutFp.Contains(f));
            var removed = withoutFp.Count(f => !withFp.Contains(f));
            var willApply = withPolicy.Mode == HostMode.Enforce;
            string changeRu;
            if (!willApply)
            {
                changeRu = "наблюдение — не применяется";
            }
            else if (added == 0 && removed == 0)
            {
                changeRu = "без изменений";
            }
            else
            {
                var parts = new List<string>();
                if (added > 0) parts.Add(MkFw.Server.Ui.RuPlural.PlusRules(added));
                if (removed > 0) parts.Add($"−{removed}");
                changeRu = string.Join(" / ", parts);
            }

            result.Add(new AffectedHostDiff
            {
                HostId = host.Id,
                Hostname = host.Hostname,
                GroupName = hit.Group.Name,
                EffectiveMode = withPolicy.Mode,
                ChangeRu = changeRu,
                WillApply = willApply,
                Added = added,
                Removed = removed,
            });
        }

        return result.OrderBy(x => x.Hostname, StringComparer.OrdinalIgnoreCase).ToList();
    }

    private async Task<HashSet<string>> FingerprintsWithoutPolicyAsync(
        HostEntity host,
        Guid excludePolicyId,
        CancellationToken ct)
    {
        var hostMemberships = await memberships.ResolveAsync(host, ct).ConfigureAwait(false);
        var groups = hostMemberships
            .OrderBy(m => m.Group.Order)
            .ThenBy(m => m.Group.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();
        var hostRulesGlobal = await settings.GetBoolAsync(SettingRegistry.PolicyHostRulesEnabledKey, ct)
            .ConfigureAwait(false);
        var (hostRulesOn, _) = ResolveHostRulesEnabled(groups, hostRulesGlobal);
        var rules = await BuildRulesAsync(host, groups, hostRulesOn, ct, excludePolicyId).ConfigureAwait(false);
        return rules.Select(r => r.Fingerprint).ToHashSet(StringComparer.Ordinal);
    }

    private static (HostMode Mode, string SourceRu) ResolveMode(HostEntity host, List<HostGroupMembership> groups)
    {
        if (!host.ModeInherited)
        {
            return (host.Mode, "задано на хосте");
        }

        foreach (var m in groups)
        {
            if (m.Group.Mode is { } mode)
            {
                return (mode, $"из группы «{m.Group.Name}»");
            }
        }

        return (HostMode.MonitorOnly, "из общих настроек (по умолчанию — наблюдение)");
    }

    private static (InboundDefault Value, string SourceRu) ResolveInbound(
        HostEntity host,
        List<HostGroupMembership> groups)
    {
        if (!host.InboundDefaultInherited)
        {
            return (host.InboundDefault, "задано на хосте");
        }

        foreach (var m in groups)
        {
            if (m.Group.InboundDefault is { } inbound)
            {
                return (inbound, $"из группы «{m.Group.Name}»");
            }
        }

        var fromPolicies = new List<(InboundDefault V, string PolicyName, string GroupName)>();
        foreach (var m in groups)
        {
            foreach (var a in m.Group.PolicyAssignments.Where(x => x.Enabled && x.Policy is { Enabled: true }))
            {
                if (a.Policy!.InboundDefault is { } piv)
                {
                    fromPolicies.Add((piv, a.Policy.Name, m.Group.Name));
                }
            }
        }

        if (fromPolicies.Count > 0)
        {
            var strictest = fromPolicies
                .OrderByDescending(x => Strictness(x.V))
                .First();
            return (strictest.V, $"из политики «{strictest.PolicyName}» (группа «{strictest.GroupName}»)");
        }

        return (InboundDefault.AsIs, "из общих настроек (как есть)");
    }

    private static (bool Enabled, string SourceRu) ResolveNetStats(
        HostEntity host,
        List<HostGroupMembership> groups,
        bool global)
    {
        if (host.NetStatsOverride == NetStatsOverride.Enabled)
        {
            return (true, "задано на хосте");
        }

        if (host.NetStatsOverride == NetStatsOverride.Disabled)
        {
            return (false, "задано на хосте");
        }

        foreach (var m in groups)
        {
            if (m.Group.NetStatsOverride is NetStatsOverride.Enabled)
            {
                return (true, $"из группы «{m.Group.Name}»");
            }

            if (m.Group.NetStatsOverride is NetStatsOverride.Disabled)
            {
                return (false, $"из группы «{m.Group.Name}»");
            }
        }

        return (global, "из общих настроек");
    }

    /// <summary>Хост → первая группа, где задано → общая настройка.</summary>
    private static (T Value, string SourceRu) ResolveNullable<T>(
        T? onHost, List<HostGroupMembership> groups, Func<HostGroup, T?> onGroup, T global)
        where T : struct
    {
        if (onHost is { } own)
        {
            return (own, "задано на хосте");
        }

        foreach (var m in groups)
        {
            if (onGroup(m.Group) is { } v)
            {
                return (v, $"из группы «{m.Group.Name}»");
            }
        }

        return (global, "из общих настроек");
    }

    private static (bool Enabled, string SourceRu) ResolveHostRulesEnabled(
        List<HostGroupMembership> groups,
        bool global)
    {
        foreach (var m in groups)
        {
            if (m.Group.HostRulesEnabled is { } v)
            {
                return (v, $"из группы «{m.Group.Name}»");
            }
        }

        return (global, "из общих настроек");
    }

    private async Task<List<EffectiveRule>> BuildRulesAsync(
        HostEntity host,
        List<HostGroupMembership> groups,
        bool includeHostRules,
        CancellationToken ct,
        Guid? excludePolicyId = null)
    {
        var objects = await db.NetObjects.AsNoTracking().ToDictionaryAsync(o => o.Id, ct).ConfigureAwait(false);
        IReadOnlyList<HostRule> hostRules = [];
        if (includeHostRules)
        {
            hostRules = await db.HostRules.AsNoTracking()
                .Where(r => r.HostId == host.Id && r.Enabled)
                .OrderBy(r => r.Order)
                .ToListAsync(ct)
                .ConfigureAwait(false);
        }

        return BuildRulesFrom(host, groups, includeHostRules, objects, hostRules, excludePolicyId);
    }

    private static List<EffectiveRule> BuildRulesFrom(
        HostEntity host,
        List<HostGroupMembership> groups,
        bool includeHostRules,
        IReadOnlyDictionary<Guid, NetObject> objects,
        IReadOnlyList<HostRule> hostRules,
        Guid? excludePolicyId = null)
    {
        _ = host;
        var list = new List<EffectiveRule>();
        var order = 0;

        foreach (var m in groups)
        {
            var policies = m.Group.PolicyAssignments
                .Where(a => a.Enabled && a.Policy is { Enabled: true })
                .Where(a => excludePolicyId is null || a.PolicyId != excludePolicyId)
                .Select(a => a.Policy!)
                .OrderBy(p => p.Name, StringComparer.OrdinalIgnoreCase)
                .ToList();

            foreach (var policy in policies)
            {
                foreach (var pr in policy.Rules.Where(r => r.Enabled).OrderBy(r => r.Order))
                {
                    if (!TryExpand(pr, objects, order++, out var draft, out _))
                    {
                        continue;
                    }

                    draft = WithSource(draft, $"Политика «{policy.Name}» / группа «{m.Group.Name}»");
                    list.Add(new EffectiveRule
                    {
                        Draft = draft,
                        SourceRu = draft.SourceLabelRu!,
                        Fingerprint = Fingerprint(draft),
                    });
                }
            }
        }

        if (includeHostRules)
        {
            foreach (var hr in hostRules)
            {
                if (!TryExpandHost(hr, objects, order++, out var draft, out _))
                {
                    continue;
                }

                draft = WithSource(draft, "Карточка хоста");
                list.Add(new EffectiveRule
                {
                    Draft = draft,
                    SourceRu = draft.SourceLabelRu!,
                    Fingerprint = Fingerprint(draft),
                });
            }
        }

        return list;
    }

    internal static bool TryExpand(
        PolicyRule pr,
        IReadOnlyDictionary<Guid, NetObject> objects,
        int order,
        out HostRuleDraft draft,
        out string? errorRu)
    {
        draft = null!;
        errorRu = null;
        var protocol = pr.Protocol;
        var ports = pr.Ports;
        var remotes = pr.RemoteAddresses;

        if (pr.ServiceObjectId is { } sid)
        {
            if (!objects.TryGetValue(sid, out var so) || so.Kind != NetObjectKind.Service)
            {
                errorRu = "Объект-сервис не найден.";
                return false;
            }

            if (!NetObjectValue.TryParseService(so.Value, out protocol, out ports, out errorRu))
            {
                return false;
            }
        }

        if (pr.AddressObjectId is { } aid)
        {
            if (!objects.TryGetValue(aid, out var ao) || ao.Kind != NetObjectKind.Addresses)
            {
                errorRu = "Объект-адреса не найден.";
                return false;
            }

            remotes = ao.Value;
        }

        draft = new HostRuleDraft
        {
            Order = order,
            Direction = pr.Direction == HostRuleDirection.Out ? RuleDirection.Out : RuleDirection.In,
            Action = pr.Action == HostRuleAction.Deny ? RuleAction.Deny : RuleAction.Allow,
            Protocol = MapProto(protocol),
            Ports = ports,
            RemoteAddresses = remotes,
            Comment = pr.Comment,
            Enabled = true,
            ServiceObjectId = pr.ServiceObjectId,
            AddressObjectId = pr.AddressObjectId,
        };
        return true;
    }

    internal static bool TryExpandHost(
        HostRule hr,
        IReadOnlyDictionary<Guid, NetObject> objects,
        int order,
        out HostRuleDraft draft,
        out string? errorRu)
    {
        draft = null!;
        errorRu = null;
        var protocol = hr.Protocol;
        var ports = hr.Ports;
        var remotes = hr.RemoteAddresses;

        if (hr.ServiceObjectId is { } sid)
        {
            if (!objects.TryGetValue(sid, out var so) || so.Kind != NetObjectKind.Service)
            {
                errorRu = "Объект-сервис не найден.";
                return false;
            }

            if (!NetObjectValue.TryParseService(so.Value, out protocol, out ports, out errorRu))
            {
                return false;
            }
        }

        if (hr.AddressObjectId is { } aid)
        {
            if (!objects.TryGetValue(aid, out var ao) || ao.Kind != NetObjectKind.Addresses)
            {
                errorRu = "Объект-адреса не найден.";
                return false;
            }

            remotes = ao.Value;
        }

        draft = new HostRuleDraft
        {
            Order = order,
            Direction = hr.Direction == HostRuleDirection.Out ? RuleDirection.Out : RuleDirection.In,
            Action = hr.Action == HostRuleAction.Deny ? RuleAction.Deny : RuleAction.Allow,
            Protocol = MapProto(protocol),
            Ports = ports,
            RemoteAddresses = remotes,
            Comment = hr.Comment,
            Enabled = hr.Enabled,
            ServiceObjectId = hr.ServiceObjectId,
            AddressObjectId = hr.AddressObjectId,
        };
        return true;
    }

    private static HostRuleDraft WithSource(HostRuleDraft d, string source) => new()
    {
        Order = d.Order,
        Direction = d.Direction,
        Action = d.Action,
        Protocol = d.Protocol,
        Ports = d.Ports,
        RemoteAddresses = d.RemoteAddresses,
        Comment = d.Comment,
        Enabled = d.Enabled,
        ServiceObjectId = d.ServiceObjectId,
        AddressObjectId = d.AddressObjectId,
        SourceLabelRu = source,
    };

    private static string Fingerprint(HostRuleDraft d) =>
        string.Join('|',
            d.Direction, d.Action, d.Protocol,
            d.Ports ?? "", d.RemoteAddresses ?? "", d.Enabled);

    private static int Strictness(InboundDefault v) => v switch
    {
        InboundDefault.DenyEverywhere => 3,
        InboundDefault.DenyOwnSubnet => 2,
        _ => 1,
    };

    private static RuleProtocol MapProto(HostRuleProtocol p) => p switch
    {
        HostRuleProtocol.Udp => RuleProtocol.Udp,
        HostRuleProtocol.Icmp => RuleProtocol.Icmp,
        HostRuleProtocol.Any => RuleProtocol.Any,
        _ => RuleProtocol.Tcp,
    };

}
