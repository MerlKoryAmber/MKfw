using Microsoft.EntityFrameworkCore;
using MkFw.Server.Agents;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;
using MkFw.Server.Settings;
using MkFw.Server.Users;

namespace MkFw.Server.Agents.Apply;

/// <summary>
/// Поэтапная выкатка политики. Мутации — в своей DI-области + <see cref="RolloutGate"/>
/// (нет устаревшего трекера Blazor, нет гонок с фоном).
/// Кнопки сохраняют действие и возвращаются сразу; порцию шлёт фон по сигналу.
/// </summary>
public sealed class RolloutService(IServiceScopeFactory scopes, RolloutGate gate, RolloutWake wake)
{
    public async Task<IReadOnlyList<RolloutHostCandidate>> GetCandidatesAsync(
        Guid policyId,
        CancellationToken ct = default)
    {
        await using var scope = scopes.CreateAsyncScope();
        var sp = scope.ServiceProvider;
        var effective = sp.GetRequiredService<EffectiveHostConfigService>();
        var hosts = sp.GetRequiredService<HostAdminService>();
        var diffs = await effective.DiffPolicyImpactAsync(policyId, ct).ConfigureAwait(false);
        var will = diffs.Where(d => d.WillApply).ToList();
        var list = await hosts.ListAsync(ct).ConfigureAwait(false);
        var byId = list.ToDictionary(h => h.Id);
        var onlineFlags = will
            .Select(d =>
            {
                byId.TryGetValue(d.HostId, out var item);
                return (d.HostId, d.Hostname, online: item?.Status == HostConnectionStatus.Online);
            })
            .ToList();
        var defaults = RolloutPlanner.SelectDefaultPilots(onlineFlags).ToHashSet();
        return will
            .OrderBy(d => d.Hostname, StringComparer.OrdinalIgnoreCase)
            .Select(d =>
            {
                byId.TryGetValue(d.HostId, out var item);
                return new RolloutHostCandidate(
                    d.HostId,
                    d.Hostname,
                    item?.OsFamily ?? OsFamily.Linux,
                    item?.Status == HostConnectionStatus.Online,
                    d.ChangeRu,
                    defaults.Contains(d.HostId));
            })
            .ToList();
    }

    public async Task<int> GetDefaultBatchSizeAsync(CancellationToken ct = default)
    {
        await using var scope = scopes.CreateAsyncScope();
        var settings = scope.ServiceProvider.GetRequiredService<ISettingsService>();
        return await settings.GetIntAsync(SettingRegistry.RolloutBatchSizeKey, ct).ConfigureAwait(false);
    }

    public async Task<Guid> StartAsync(
        Guid policyId,
        IReadOnlyList<Guid> pilotHostIds,
        int batchSize,
        string actorLogin,
        UserRole actorRole,
        CancellationToken ct = default)
    {
        var id = await gate.RunAsync(
                async c =>
                {
                    await using var scope = scopes.CreateAsyncScope();
                    return await RolloutMutations.StartAsync(
                            scope.ServiceProvider, policyId, pilotHostIds, batchSize, actorLogin, actorRole, c)
                        .ConfigureAwait(false);
                },
                RolloutGate.UiWaitTimeout,
                ct)
            .ConfigureAwait(false);
        wake.Pulse();
        return id;
    }

    public async Task<IReadOnlyList<AgentUpdateHostCandidate>> GetAgentUpdateCandidatesAsync(
        Guid? groupId,
        CancellationToken ct = default)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
        var packages = scope.ServiceProvider.GetRequiredService<AgentUpdatePackageService>();
        var hostsSvc = scope.ServiceProvider.GetRequiredService<HostAdminService>();
        var serverVersion = AgentInstallScripts.ProductVersion();
        var minAgent = new Version(0, 13, 0);

        var q = db.Hosts.AsNoTracking()
            .Where(h => !h.IsRevoked && h.ApprovalState == ApprovalState.Approved);
        if (groupId is Guid gid)
        {
            q = q.Where(h => h.GroupMemberships.Any(m => m.HostGroupId == gid));
        }

        var hosts = await q.OrderBy(h => h.Hostname).ToListAsync(ct).ConfigureAwait(false);
        var list = await hostsSvc.ListAsync(ct).ConfigureAwait(false);
        var byId = list.ToDictionary(h => h.Id);
        var eligibleOnline = new List<(Guid HostId, string Hostname, bool Online)>();
        var result = new List<AgentUpdateHostCandidate>();

        foreach (var h in hosts)
        {
            byId.TryGetValue(h.Id, out var item);
            var online = item?.Status == HostConnectionStatus.Online;
            string note;
            var eligible = false;
            if (!Contracts.Agent.AgentVersion.TryParse(h.AgentVersion, out var ver) || ver < minAgent)
            {
                note = "обновить вручную (агент ниже 0.13.0 не умеет самообновление)";
            }
            else if (!Contracts.Agent.AgentVersion.IsPackageFormat(h.PackageFormat))
            {
                note = "обновить вручную (нет формата пакета)";
            }
            else if (!Contracts.Agent.AgentVersion.IsLessThan(h.AgentVersion, serverVersion))
            {
                note = "актуален";
            }
            else if (!packages.HasPackage(serverVersion, h.PackageFormat!))
            {
                note = "нет пакета целевой версии на сервере";
            }
            else
            {
                eligible = true;
                note = $"устарел → {serverVersion}";
                eligibleOnline.Add((h.Id, h.Hostname, online));
            }

            result.Add(new AgentUpdateHostCandidate(
                h.Id, h.Hostname, h.OsFamily, h.AgentVersion, h.PackageFormat,
                online, eligible, note, DefaultPilot: false));
        }

        var defaults = RolloutPlanner.SelectDefaultPilots(eligibleOnline).ToHashSet();
        return result
            .Select(c => c with { DefaultPilot = defaults.Contains(c.HostId) })
            .ToList();
    }

    public async Task<Guid> StartAgentUpdateAsync(
        IReadOnlyList<Guid> pilotHostIds,
        int batchSize,
        string actorLogin,
        UserRole actorRole,
        Guid? groupId = null,
        IReadOnlySet<Guid>? allowNoRollbackHosts = null,
        bool skipPermissionCheck = false,
        IReadOnlySet<Guid>? onlyHosts = null,
        CancellationToken ct = default)
    {
        var id = await gate.RunAsync(
                async c =>
                {
                    await using var scope = scopes.CreateAsyncScope();
                    return await RolloutMutations.StartAgentUpdateAsync(
                            scope.ServiceProvider,
                            pilotHostIds,
                            batchSize,
                            actorLogin,
                            actorRole,
                            groupId,
                            allowNoRollbackHosts,
                            skipPermissionCheck,
                            onlyHosts,
                            c)
                        .ConfigureAwait(false);
                },
                RolloutGate.UiWaitTimeout,
                ct)
            .ConfigureAwait(false);
        wake.Pulse();
        return id;
    }

    public async Task ContinueAsync(
        Guid rolloutId, string actorLogin, UserRole actorRole, CancellationToken ct = default)
    {
        await gate.RunAsync(
                async c =>
                {
                    await using var scope = scopes.CreateAsyncScope();
                    await RolloutMutations.ContinueAsync(
                            scope.ServiceProvider, rolloutId, actorLogin, actorRole, c)
                        .ConfigureAwait(false);
                },
                RolloutGate.UiWaitTimeout,
                ct)
            .ConfigureAwait(false);
        wake.Pulse();
    }

    public async Task RetryFailedAsync(
        Guid rolloutId, string actorLogin, UserRole actorRole, CancellationToken ct = default)
    {
        await gate.RunAsync(
                async c =>
                {
                    await using var scope = scopes.CreateAsyncScope();
                    await RolloutMutations.RetryAsync(
                            scope.ServiceProvider, rolloutId, actorLogin, actorRole, c)
                        .ConfigureAwait(false);
                },
                RolloutGate.UiWaitTimeout,
                ct)
            .ConfigureAwait(false);
        wake.Pulse();
    }

    public Task CancelAsync(Guid rolloutId, string actorLogin, UserRole actorRole, CancellationToken ct = default) =>
        gate.RunAsync(
            async c =>
            {
                await using var scope = scopes.CreateAsyncScope();
                await RolloutMutations.CancelAsync(
                        scope.ServiceProvider, rolloutId, actorLogin, actorRole, c)
                    .ConfigureAwait(false);
            },
            RolloutGate.UiWaitTimeout,
            ct);

    public async Task TickAsync(CancellationToken ct = default)
    {
        await using var scope = scopes.CreateAsyncScope();
        var progressor = scope.ServiceProvider.GetRequiredService<RolloutProgressor>();
        await progressor.TickAllAsync(ct).ConfigureAwait(false);
    }

    public async Task<IReadOnlyList<RolloutListItem>> ListAsync(bool activeOnly, CancellationToken ct = default)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
        var q = db.Rollouts.AsNoTracking().Include(r => r.Hosts).AsQueryable();
        if (activeOnly)
        {
            var active = RolloutDisplay.ActiveStatuses;
            q = q.Where(r => active.Contains(r.Status));
        }

        var list = await q.OrderByDescending(r => r.CreatedAtUtc).Take(200).ToListAsync(ct).ConfigureAwait(false);
        return list.Select(RolloutPlanner.ToListItem).ToList();
    }

    public async Task<RolloutDetail?> GetAsync(Guid id, CancellationToken ct = default)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
        var r = await db.Rollouts.AsNoTracking()
            .Include(x => x.Hosts).ThenInclude(h => h.Host)
            .FirstOrDefaultAsync(x => x.Id == id, ct)
            .ConfigureAwait(false);
        return r is null ? null : RolloutPlanner.ToDetail(r);
    }

    public async Task<Guid?> GetActiveIdForPolicyAsync(Guid policyId, CancellationToken ct = default)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
        var active = RolloutDisplay.ActiveStatuses;
        return await db.Rollouts.AsNoTracking()
            .Where(r => r.Kind == RolloutKind.Policy && r.PolicyId == policyId && active.Contains(r.Status))
            .OrderByDescending(r => r.CreatedAtUtc)
            .Select(r => (Guid?)r.Id)
            .FirstOrDefaultAsync(ct)
            .ConfigureAwait(false);
    }

    public async Task<HostActiveRolloutRef?> GetActiveForHostAsync(Guid hostId, CancellationToken ct = default)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
        var active = RolloutDisplay.ActiveStatuses;
        var row = await db.RolloutHosts.AsNoTracking()
            .Include(h => h.Rollout)
            .Where(h => h.HostId == hostId && h.Rollout != null && active.Contains(h.Rollout.Status)
                        && h.Status != RolloutHostStatus.Skipped && h.Status != RolloutHostStatus.Applied
                        && h.Status != RolloutHostStatus.Superseded)
            .OrderByDescending(h => h.Rollout!.CreatedAtUtc)
            .FirstOrDefaultAsync(ct)
            .ConfigureAwait(false);
        if (row?.Rollout is null)
        {
            return null;
        }

        return new HostActiveRolloutRef(row.RolloutId, row.Rollout.PolicyName, row.Stage);
    }
}
