using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using MkFw.Contracts.Agent;
using MkFw.Contracts.Apply;
using MkFw.Server.Audit;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;
using MkFw.Server.Settings;
using MkFw.Server.Users;
using HostEntity = MkFw.Server.Data.Entities.Host;

namespace MkFw.Server.Agents.Apply;

public sealed class HostApplyService(
    MkFwDbContext db,
    ISettingsService settings,
    IAuditService audit,
    EffectiveHostConfigService effective)
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true,
    };

    public async Task<IReadOnlyList<HostRule>> ListRulesAsync(Guid hostId, CancellationToken ct = default) =>
        await db.HostRules.AsNoTracking()
            .Where(r => r.HostId == hostId)
            .OrderBy(r => r.Order)
            .ToListAsync(ct)
            .ConfigureAwait(false);

    public async Task<HostRule> AddRuleAsync(
        Guid hostId,
        HostRuleDraft draft,
        string actorLogin,
        UserRole actorRole,
        CancellationToken ct = default)
    {
        await ActorGuard.RequireActiveAdminAsync(db, actorLogin, actorRole, ct).ConfigureAwait(false);
        ValidateDraft(draft);
        var host = await RequireHostAsync(hostId, ct).ConfigureAwait(false);

        var maxOrder = await db.HostRules.Where(r => r.HostId == hostId)
            .Select(r => (int?)r.Order).MaxAsync(ct).ConfigureAwait(false) ?? -1;
        var rule = new HostRule
        {
            Id = Guid.NewGuid(),
            HostId = hostId,
            Order = draft.Order >= 0 ? draft.Order : maxOrder + 1,
            Direction = MapDir(draft.Direction),
            Action = MapAct(draft.Action),
            Protocol = MapProto(draft.Protocol),
            ServiceObjectId = draft.ServiceObjectId,
            AddressObjectId = draft.AddressObjectId,
            Ports = draft.ServiceObjectId is null ? (draft.Ports?.Trim() ?? string.Empty) : string.Empty,
            RemoteAddresses = draft.AddressObjectId is null
                ? (draft.RemoteAddresses?.Trim() ?? string.Empty)
                : string.Empty,
            Comment = Truncate(draft.Comment, 512),
            Enabled = draft.Enabled,
            CreatedBy = actorLogin.Trim(),
            CreatedAtUtc = DateTimeOffset.UtcNow,
        };
        db.HostRules.Add(rule);
        await db.SaveChangesAsync(ct).ConfigureAwait(false);
        await audit.WriteAsync(
                actorLogin,
                AuditActions.HostRuleAdd,
                hostId.ToString("D"),
                after: AuditDisplay.HostRuleRu(rule),
                cancellationToken: ct)
            .ConfigureAwait(false);
        _ = host;
        return rule;
    }

    public async Task UpdateRuleAsync(
        Guid hostId,
        Guid ruleId,
        HostRuleDraft draft,
        string actorLogin,
        UserRole actorRole,
        CancellationToken ct = default)
    {
        await ActorGuard.RequireActiveAdminAsync(db, actorLogin, actorRole, ct).ConfigureAwait(false);
        ValidateDraft(draft);
        var rule = await db.HostRules.FirstOrDefaultAsync(r => r.Id == ruleId && r.HostId == hostId, ct)
            .ConfigureAwait(false)
            ?? throw new InvalidOperationException("Правило не найдено.");
        var before = AuditDisplay.HostRuleRu(rule);
        rule.Order = draft.Order;
        rule.Direction = MapDir(draft.Direction);
        rule.Action = MapAct(draft.Action);
        rule.Protocol = MapProto(draft.Protocol);
        rule.ServiceObjectId = draft.ServiceObjectId;
        rule.AddressObjectId = draft.AddressObjectId;
        rule.Ports = draft.ServiceObjectId is null ? (draft.Ports?.Trim() ?? string.Empty) : string.Empty;
        rule.RemoteAddresses = draft.AddressObjectId is null
            ? (draft.RemoteAddresses?.Trim() ?? string.Empty)
            : string.Empty;
        rule.Comment = Truncate(draft.Comment, 512);
        rule.Enabled = draft.Enabled;
        rule.UpdatedBy = actorLogin.Trim();
        rule.UpdatedAtUtc = DateTimeOffset.UtcNow;
        await db.SaveChangesAsync(ct).ConfigureAwait(false);
        await audit.WriteAsync(
                actorLogin,
                AuditActions.HostRuleUpdate,
                hostId.ToString("D"),
                before: before,
                after: AuditDisplay.HostRuleRu(rule),
                cancellationToken: ct)
            .ConfigureAwait(false);
    }

    public async Task DeleteRuleAsync(
        Guid hostId,
        Guid ruleId,
        string actorLogin,
        UserRole actorRole,
        CancellationToken ct = default)
    {
        await ActorGuard.RequireActiveAdminAsync(db, actorLogin, actorRole, ct).ConfigureAwait(false);
        var rule = await db.HostRules.FirstOrDefaultAsync(r => r.Id == ruleId && r.HostId == hostId, ct)
            .ConfigureAwait(false)
            ?? throw new InvalidOperationException("Правило не найдено.");
        var before = AuditDisplay.HostRuleRu(rule);
        db.HostRules.Remove(rule);
        await db.SaveChangesAsync(ct).ConfigureAwait(false);
        await audit.WriteAsync(
                actorLogin,
                AuditActions.HostRuleDelete,
                hostId.ToString("D"),
                before: before,
                cancellationToken: ct)
            .ConfigureAwait(false);
    }

    public async Task SetModeAsync(
        Guid hostId,
        HostMode mode,
        string actorLogin,
        UserRole actorRole,
        CancellationToken ct = default)
    {
        await ActorGuard.RequireActiveAdminAsync(db, actorLogin, actorRole, ct).ConfigureAwait(false);
        var host = await RequireHostAsync(hostId, ct).ConfigureAwait(false);
        if (host.Mode == mode && mode == HostMode.Enforce
            && host.ApplyStatus != ApplyStatus.PendingClear)
        {
            return;
        }

        if (host.Mode == mode && mode == HostMode.MonitorOnly
            && host.ApplyStatus is ApplyStatus.PendingClear or ApplyStatus.Cleared or ApplyStatus.None)
        {
            return;
        }

        var before = AuditDisplay.ModeRu(host.Mode);
        host.ModeInherited = false;
        host.Mode = mode;

        if (mode == HostMode.MonitorOnly)
        {
            // переход в наблюдение = снять все свои правила (список в БД сохраняется)
            host.ApplyStatus = ApplyStatus.PendingClear;
            host.ApplyError = null;
            await db.SaveChangesAsync(ct).ConfigureAwait(false);
            await audit.WriteAsync(
                    actorLogin,
                    AuditActions.HostModeChange,
                    hostId.ToString("D"),
                    before: before,
                    after: AuditDisplay.ModeRu(mode),
                    cancellationToken: ct)
                .ConfigureAwait(false);
            await audit.WriteAsync(
                    actorLogin,
                    AuditActions.HostApplyClearRequested,
                    hostId.ToString("D"),
                    after: "Правила MK FW будут сняты с хоста; список в панели сохранится",
                    cancellationToken: ct)
                .ConfigureAwait(false);
            return;
        }

        // Enforce — блок при GPO на Windows
        var gpo = await GetWindowsGpoBlockAsync(hostId, ct).ConfigureAwait(false);
        if (gpo.Blocked)
        {
            throw new InvalidOperationException(gpo.ReasonRu
                ?? "Локальные правила файрвола запрещены групповой политикой домена");
        }

        // Enforce — набор ставится снова (compile → Pending)
        await db.SaveChangesAsync(ct).ConfigureAwait(false);
        await audit.WriteAsync(
                actorLogin,
                AuditActions.HostModeChange,
                hostId.ToString("D"),
                before: before,
                after: AuditDisplay.ModeRu(mode),
                cancellationToken: ct)
            .ConfigureAwait(false);

        await RequestApplyCoreAsync(host, actorLogin, ct).ConfigureAwait(false);
    }

    public async Task SetModeInheritedAsync(
        Guid hostId,
        bool inherited,
        string actorLogin,
        UserRole actorRole,
        CancellationToken ct = default)
    {
        await ActorGuard.RequireActiveAdminAsync(db, actorLogin, actorRole, ct).ConfigureAwait(false);
        var host = await RequireHostAsync(hostId, ct).ConfigureAwait(false);
        if (host.ModeInherited == inherited) return;
        host.ModeInherited = inherited;
        await db.SaveChangesAsync(ct).ConfigureAwait(false);
        var cfg = await effective.ResolveAsync(host, ct).ConfigureAwait(false);
        await audit.WriteAsync(
                actorLogin,
                AuditActions.HostModeChange,
                hostId.ToString("D"),
                after: inherited ? $"наследование ({cfg.ModeSourceRu})" : AuditDisplay.ModeRu(host.Mode),
                cancellationToken: ct)
            .ConfigureAwait(false);
    }

    public async Task SetInboundDefaultAsync(
        Guid hostId,
        InboundDefault inbound,
        string actorLogin,
        UserRole actorRole,
        CancellationToken ct = default)
    {
        await ActorGuard.RequireActiveAdminAsync(db, actorLogin, actorRole, ct).ConfigureAwait(false);
        var host = await RequireHostAsync(hostId, ct).ConfigureAwait(false);
        if (!host.InboundDefaultInherited && host.InboundDefault == inbound) return;
        var before = host.InboundDefaultInherited ? "наследование" : InboundRu(host.InboundDefault);
        host.InboundDefaultInherited = false;
        host.InboundDefault = inbound;
        await db.SaveChangesAsync(ct).ConfigureAwait(false);
        await audit.WriteAsync(
                actorLogin,
                AuditActions.HostInboundDefaultChange,
                hostId.ToString("D"),
                before: before,
                after: InboundRu(inbound),
                cancellationToken: ct)
            .ConfigureAwait(false);
    }

    public async Task SetInboundDefaultInheritedAsync(
        Guid hostId,
        bool inherited,
        string actorLogin,
        UserRole actorRole,
        CancellationToken ct = default)
    {
        await ActorGuard.RequireActiveAdminAsync(db, actorLogin, actorRole, ct).ConfigureAwait(false);
        var host = await RequireHostAsync(hostId, ct).ConfigureAwait(false);
        if (host.InboundDefaultInherited == inherited) return;
        host.InboundDefaultInherited = inherited;
        await db.SaveChangesAsync(ct).ConfigureAwait(false);
        var cfg = await effective.ResolveAsync(host, ct).ConfigureAwait(false);
        await audit.WriteAsync(
                actorLogin,
                AuditActions.HostInboundDefaultChange,
                hostId.ToString("D"),
                after: inherited ? $"наследование ({cfg.InboundDefaultSourceRu})" : InboundRu(host.InboundDefault),
                cancellationToken: ct)
            .ConfigureAwait(false);
    }

    public async Task<ApplyPreview> PreviewAsync(
        Guid hostId,
        CancellationToken ct = default)
    {
        var host = await RequireHostAsync(hostId, ct).ConfigureAwait(false);
        var cfg = await effective.ResolveAsync(host, ct).ConfigureAwait(false);
        var own = await GetOwnSubnetsAsync(hostId, ct).ConfigureAwait(false);
        var input = await BuildCompileInputAsync(host, cfg, own, ct).ConfigureAwait(false);
        var compiled = DesiredStateCompiler.Compile(input);
        var maps = await GetContainerPortsAsync(hostId, ct).ConfigureAwait(false);
        var previewPorts = host.OsFamily == OsFamily.Windows
            ? Array.Empty<ContainerPortPreview>()
            : BuildContainerPortPreview(compiled, maps, cfg.InboundDefault);
        string? nftText = null;
        IReadOnlyList<WindowsFirewallRuleSpec> winRules = [];
        IReadOnlyList<WindowsProfilePreview> profilesNow = [];
        IReadOnlyList<WindowsProfilePreview> profilesAfter = [];
        if (compiled.Ok && host.OsFamily == OsFamily.Linux)
        {
            var containerMaps = maps.Select(m => new ContainerPortMap
            {
                Protocol = m.Protocol,
                HostPort = m.HostPort,
                ContainerAddress = m.ContainerAddress,
                ContainerPort = m.ContainerPort,
            }).ToList();
            nftText = NftRulesetBuilder.Build(compiled.Rules, containerMaps);
        }
        else if (compiled.Ok && host.OsFamily == OsFamily.Windows)
        {
            var (now, after, anyBlock) = await ReadWindowsProfilesAsync(hostId, ct).ConfigureAwait(false);
            profilesNow = now;
            profilesAfter = after;
            winRules = WindowsRuleSetBuilder.Build(compiled.Rules, new WindowsBuildContext
            {
                AnyProfileDefaultInboundBlock = anyBlock,
            });
        }

        var warnings = host.OsFamily == OsFamily.Linux
            ? await BuildFirewalldAllowWarningsAsync(hostId, compiled, ct).ConfigureAwait(false)
            : Array.Empty<string>();
        var gpo = await GetWindowsGpoBlockAsync(hostId, ct).ConfigureAwait(false);
        return new ApplyPreview(
            compiled, own, previewPorts, nftText, warnings, winRules, profilesNow, profilesAfter, gpo, cfg);
    }

    public async Task<WindowsGpoBlockInfo> GetWindowsGpoBlockAsync(
        Guid hostId,
        CancellationToken ct = default)
    {
        var host = await db.Hosts.AsNoTracking().FirstOrDefaultAsync(h => h.Id == hostId, ct)
            .ConfigureAwait(false);
        if (host is null || host.OsFamily != OsFamily.Windows)
        {
            return WindowsGpoBlockInfo.None;
        }

        var state = await db.HostStates.AsNoTracking()
            .FirstOrDefaultAsync(s => s.HostId == hostId, ct)
            .ConfigureAwait(false);
        if (state is null || string.IsNullOrWhiteSpace(state.RulesJson))
        {
            return WindowsGpoBlockInfo.None;
        }

        try
        {
            var payload = JsonSerializer.Deserialize<FirewallPayload>(state.RulesJson, JsonOptions);
            if (payload is null || string.IsNullOrWhiteSpace(payload.DetailJson))
            {
                return WindowsGpoBlockInfo.None;
            }

            using var doc = JsonDocument.Parse(payload.DetailJson);
            var root = doc.RootElement;
            var blocked = root.TryGetProperty("gpoBlocksLocalRules", out var b)
                          && b.ValueKind == JsonValueKind.True;
            if (!blocked
                && root.TryGetProperty("localPolicyModifyState", out var st)
                && st.TryGetInt32(out var stateCode)
                && stateCode != 0)
            {
                blocked = true;
            }

            if (!blocked)
            {
                return WindowsGpoBlockInfo.None;
            }

            var reason = root.TryGetProperty("gpoBlockReasonRu", out var r)
                ? r.GetString()
                : null;
            return new WindowsGpoBlockInfo(
                true,
                string.IsNullOrWhiteSpace(reason)
                    ? "Локальные правила файрвола запрещены групповой политикой домена"
                    : reason!);
        }
        catch
        {
            return WindowsGpoBlockInfo.None;
        }
    }

    private async Task<(
        IReadOnlyList<WindowsProfilePreview> Now,
        IReadOnlyList<WindowsProfilePreview> After,
        bool AnyInboundBlock)> ReadWindowsProfilesAsync(Guid hostId, CancellationToken ct)
    {
        var state = await db.HostStates.AsNoTracking()
            .FirstOrDefaultAsync(s => s.HostId == hostId, ct)
            .ConfigureAwait(false);
        if (state is null || string.IsNullOrWhiteSpace(state.RulesJson))
        {
            return ([], [], false);
        }

        try
        {
            var payload = JsonSerializer.Deserialize<FirewallPayload>(state.RulesJson, JsonOptions);
            if (payload is null || string.IsNullOrWhiteSpace(payload.DetailJson))
            {
                return ([], [], false);
            }

            using var doc = JsonDocument.Parse(payload.DetailJson);
            if (!doc.RootElement.TryGetProperty("profiles", out var profiles)
                || profiles.ValueKind != JsonValueKind.Object)
            {
                return ([], [], false);
            }

            var now = new List<WindowsProfilePreview>();
            var after = new List<WindowsProfilePreview>();
            var anyBlock = false;
            foreach (var p in profiles.EnumerateObject())
            {
                var enabled = p.Value.TryGetProperty("enabled", out var en) && en.GetBoolean();
                var inbound = p.Value.TryGetProperty("defaultInbound", out var di)
                    ? di.GetString() ?? "Allow"
                    : "Allow";
                var outbound = p.Value.TryGetProperty("defaultOutbound", out var dout)
                    ? dout.GetString() ?? "Allow"
                    : "Allow";
                now.Add(new WindowsProfilePreview(p.Name, enabled, inbound, outbound));
                if (string.Equals(inbound, "Block", StringComparison.OrdinalIgnoreCase) && enabled)
                {
                    anyBlock = true;
                    after.Add(new WindowsProfilePreview(p.Name, true, inbound, outbound));
                }
                else
                {
                    after.Add(new WindowsProfilePreview(p.Name, true, "Allow", "Allow"));
                }
            }

            return (now, after, anyBlock);
        }
        catch
        {
            return ([], [], false);
        }
    }

    /// <summary>
    /// Allow на порт, который firewalld хоста не пропускает — MK FW его не откроет.
    /// </summary>
    internal async Task<IReadOnlyList<string>> BuildFirewalldAllowWarningsAsync(
        Guid hostId,
        CompileResult compiled,
        CancellationToken ct)
    {
        if (!compiled.Ok)
        {
            return [];
        }

        var state = await db.HostStates.AsNoTracking()
            .FirstOrDefaultAsync(s => s.HostId == hostId, ct)
            .ConfigureAwait(false);
        if (state is null || string.IsNullOrWhiteSpace(state.RulesJson))
        {
            return [];
        }

        List<FirewallRuleDto>? snapRules;
        try
        {
            var payload = JsonSerializer.Deserialize<FirewallPayload>(state.RulesJson, JsonOptions);
            snapRules = payload?.Rules?.ToList();
        }
        catch
        {
            return [];
        }

        if (snapRules is null || snapRules.Count == 0)
        {
            return [];
        }

        var openPorts = new HashSet<int>();
        var zoneAccept = false;
        foreach (var r in snapRules)
        {
            if (string.Equals(r.Source, "MkFw", StringComparison.OrdinalIgnoreCase)
                || string.Equals(r.ProfileOrZone, "mkfw", StringComparison.OrdinalIgnoreCase)
                || FirewallRuleFilters.IsContainerZoneOrPolicy(r))
            {
                continue;
            }

            if (string.Equals(r.Action, "Allow", StringComparison.OrdinalIgnoreCase)
                && (r.Name?.Contains("target", StringComparison.OrdinalIgnoreCase) == true
                    || string.Equals(r.Action, "Allow", StringComparison.OrdinalIgnoreCase)
                       && r.Name?.Contains("/target", StringComparison.Ordinal) == true))
            {
                if (r.Name?.Contains("target", StringComparison.OrdinalIgnoreCase) == true
                    && string.Equals(r.Action, "Allow", StringComparison.OrdinalIgnoreCase))
                {
                    zoneAccept = true;
                }
            }

            if (string.Equals(r.Action, "Allow", StringComparison.OrdinalIgnoreCase)
                || string.Equals(r.Action, "Accept", StringComparison.OrdinalIgnoreCase))
            {
                foreach (var p in ParsePorts(r.LocalPorts))
                {
                    openPorts.Add(p);
                }

                // службы: ssh→22 и т.п. — грубо по имени
                if (!string.IsNullOrWhiteSpace(r.Service))
                {
                    foreach (var p in WellKnownServicePorts(r.Service))
                    {
                        openPorts.Add(p);
                    }
                }

                if (r.Name?.StartsWith("service:", StringComparison.OrdinalIgnoreCase) == true)
                {
                    foreach (var p in WellKnownServicePorts(r.Name["service:".Length..]))
                    {
                        openPorts.Add(p);
                    }
                }
            }
        }

        if (zoneAccept)
        {
            return [];
        }

        var warnings = new List<string>();
        foreach (var rule in compiled.Rules.Where(r =>
                     r.Kind == "host"
                     && string.Equals(r.Action, "Allow", StringComparison.OrdinalIgnoreCase)
                     && !string.IsNullOrWhiteSpace(r.Port)))
        {
            if (!int.TryParse(rule.Port, out var port))
            {
                continue;
            }

            if (!openPorts.Contains(port))
            {
                warnings.Add(
                    $"firewalld хоста закрывает порт {port}; MK FW его не откроет.");
            }
        }

        return warnings.Distinct(StringComparer.Ordinal).ToList();
    }

    private static IEnumerable<int> ParsePorts(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) yield break;
        foreach (var token in raw.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (int.TryParse(token, out var p) && p is > 0 and <= 65535)
            {
                yield return p;
            }
        }
    }

    private static IEnumerable<int> WellKnownServicePorts(string service)
    {
        var s = service.Trim().ToLowerInvariant();
        return s switch
        {
            "ssh" => [22],
            "http" => [80],
            "https" => [443],
            "cockpit" => [9090],
            "dns" => [53],
            "dhcpv6-client" => [],
            _ => [],
        };
    }

    public async Task<long> RequestApplyAsync(
        Guid hostId,
        string actorLogin,
        UserRole actorRole,
        CancellationToken ct = default,
        Func<long, string>? auditAfterFactory = null)
    {
        await ActorGuard.RequireActiveAdminAsync(db, actorLogin, actorRole, ct).ConfigureAwait(false);
        var host = await RequireHostAsync(hostId, ct).ConfigureAwait(false);
        var cfg = await effective.ResolveAsync(host, ct).ConfigureAwait(false);
        if (cfg.Mode != HostMode.Enforce)
        {
            throw new InvalidOperationException("Сначала включите режим «Применять».");
        }

        var gpo = await GetWindowsGpoBlockAsync(hostId, ct).ConfigureAwait(false);
        if (gpo.Blocked)
        {
            throw new InvalidOperationException(gpo.ReasonRu
                ?? "Локальные правила файрвола запрещены групповой политикой домена");
        }

        return await RequestApplyCoreAsync(host, actorLogin, ct, auditAfterFactory).ConfigureAwait(false);
    }

    private async Task<long> RequestApplyCoreAsync(
        HostEntity host,
        string actorLogin,
        CancellationToken ct,
        Func<long, string>? auditAfterFactory = null)
    {
        var cfg = await effective.ResolveAsync(host, ct).ConfigureAwait(false);
        var own = await GetOwnSubnetsAsync(host.Id, ct).ConfigureAwait(false);
        var input = await BuildCompileInputAsync(host, cfg, own, ct).ConfigureAwait(false);
        var compiled = DesiredStateCompiler.Compile(input);
        if (!compiled.Ok)
        {
            throw new InvalidOperationException(compiled.ErrorRu ?? "Компиляция отклонена.");
        }

        var window = await settings.GetIntAsync(SettingRegistry.ApplyConfirmWindowSecondsKey, ct)
            .ConfigureAwait(false);
        host.DesiredVersion += 1;
        host.DesiredHash = compiled.Hash;
        host.ApplyStatus = ApplyStatus.Pending;
        host.ApplyError = null;

        var rulesJson = JsonSerializer.Serialize(compiled.Rules, JsonOptions);
        var existing = await db.HostDesiredStates.FirstOrDefaultAsync(d => d.HostId == host.Id, ct)
            .ConfigureAwait(false);
        if (existing is null)
        {
            db.HostDesiredStates.Add(new HostDesiredState
            {
                HostId = host.Id,
                Version = host.DesiredVersion,
                Hash = compiled.Hash,
                RulesJson = rulesJson,
                ConfirmWindowSeconds = window,
                CreatedAtUtc = DateTimeOffset.UtcNow,
            });
        }
        else
        {
            existing.Version = host.DesiredVersion;
            existing.Hash = compiled.Hash;
            existing.RulesJson = rulesJson;
            existing.ConfirmWindowSeconds = window;
            existing.CreatedAtUtc = DateTimeOffset.UtcNow;
        }

        await db.SaveChangesAsync(ct).ConfigureAwait(false);
        var after = auditAfterFactory?.Invoke(host.DesiredVersion)
                    ?? AuditDisplay.ApplyRequestedRu(host.DesiredVersion, compiled.Rules.Count);
        await audit.WriteAsync(
                actorLogin,
                AuditActions.HostApplyRequested,
                host.Id.ToString("D"),
                after: after,
                cancellationToken: ct)
            .ConfigureAwait(false);
        return host.DesiredVersion;
    }

    /// <summary>Только при ApplyStatus=Pending — замороженный набор, без перекомпиляции.</summary>
    public async Task<DesiredStateDto?> GetDesiredAsync(Guid hostId, CancellationToken ct = default)
    {
        var host = await db.Hosts.AsNoTracking().FirstOrDefaultAsync(h => h.Id == hostId, ct)
            .ConfigureAwait(false);
        if (host is null || host.IsRevoked || host.DesiredVersion <= 0)
        {
            return null;
        }

        var cfgMode = await effective.ResolveAsync(host, ct).ConfigureAwait(false);
        if (cfgMode.Mode != HostMode.Enforce)
        {
            return null;
        }

        if (host.ApplyStatus != ApplyStatus.Pending)
        {
            return null;
        }

        var frozen = await db.HostDesiredStates.AsNoTracking()
            .FirstOrDefaultAsync(d => d.HostId == hostId, ct)
            .ConfigureAwait(false);
        if (frozen is null || frozen.Version != host.DesiredVersion)
        {
            return null;
        }

        List<CompiledFirewallRule>? rules;
        try
        {
            rules = JsonSerializer.Deserialize<List<CompiledFirewallRule>>(frozen.RulesJson, JsonOptions);
        }
        catch
        {
            return null;
        }

        if (rules is null)
        {
            return null;
        }

        return new DesiredStateDto
        {
            SchemaVersion = 2,
            Version = frozen.Version,
            Hash = frozen.Hash,
            ConfirmWindowSeconds = frozen.ConfirmWindowSeconds,
            Rules = rules,
        };
    }

    public async Task AcceptApplyResultAsync(
        Guid hostId,
        ApplyResultRequest request,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        var host = await db.Hosts.FirstOrDefaultAsync(h => h.Id == hostId, ct).ConfigureAwait(false);
        if (host is null || host.IsRevoked)
        {
            throw new AgentProtocolException("Хост отозван или не найден.")
            {
                StatusCode = StatusCodes.Status403Forbidden,
            };
        }

        var status = request.Status?.Trim() ?? string.Empty;

        // Снятие правил: при PendingClear — независимо от version. Список HostRule в БД не трогаем.
        if (string.Equals(status, nameof(ApplyResultStatus.Cleared), StringComparison.OrdinalIgnoreCase))
        {
            if (host.ApplyStatus != ApplyStatus.PendingClear)
            {
                await audit.WriteAsync(
                        "agent",
                        AuditActions.HostApplyResultStale,
                        hostId.ToString("D"),
                        after: $"Снятие не ожидалось (версия {request.Version})",
                        cancellationToken: ct)
                    .ConfigureAwait(false);
                return;
            }

            host.Mode = HostMode.MonitorOnly;
            host.ApplyStatus = ApplyStatus.Cleared;
            host.ApplyError = null;
            host.DesiredVersion = 0;
            host.DesiredHash = null;
            host.AppliedVersion = 0;
            var frozen = await db.HostDesiredStates.FirstOrDefaultAsync(d => d.HostId == hostId, ct)
                .ConfigureAwait(false);
            if (frozen is not null)
            {
                db.HostDesiredStates.Remove(frozen);
            }

            await db.SaveChangesAsync(ct).ConfigureAwait(false);
            await audit.WriteAsync(
                    "agent",
                    AuditActions.HostApplyResult,
                    hostId.ToString("D"),
                    after: "Снято",
                    cancellationToken: ct)
                .ConfigureAwait(false);
            return;
        }

        if (request.Version != host.DesiredVersion)
        {
            await audit.WriteAsync(
                    "agent",
                    AuditActions.HostApplyResultStale,
                    hostId.ToString("D"),
                    after: $"Версия {request.Version} устарела (желаемая {host.DesiredVersion})",
                    cancellationToken: ct)
                .ConfigureAwait(false);
            return;
        }

        host.ApplyError = Truncate(request.Error, 1024);
        if (string.Equals(status, nameof(ApplyResultStatus.Applied), StringComparison.OrdinalIgnoreCase))
        {
            host.AppliedVersion = request.Version;
            host.ApplyStatus = ApplyStatus.Applied;
            host.ApplyError = null;
        }
        else if (string.Equals(status, nameof(ApplyResultStatus.Rejected), StringComparison.OrdinalIgnoreCase))
        {
            host.ApplyStatus = ApplyStatus.Rejected;
        }
        else if (string.Equals(status, nameof(ApplyResultStatus.RolledBack), StringComparison.OrdinalIgnoreCase))
        {
            host.ApplyStatus = ApplyStatus.RolledBack;
        }

        await db.SaveChangesAsync(ct).ConfigureAwait(false);
        await audit.WriteAsync(
                "agent",
                AuditActions.HostApplyResult,
                hostId.ToString("D"),
                after: AuditDisplay.ApplyResultRu(status, request.Version, request.Error),
                cancellationToken: ct)
            .ConfigureAwait(false);
    }

    public async Task AcceptConfirmAsync(Guid hostId, ConfirmRequest request, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        var host = await db.Hosts.AsNoTracking().FirstOrDefaultAsync(h => h.Id == hostId, ct)
            .ConfigureAwait(false);
        if (host is null || host.IsRevoked)
        {
            throw new AgentProtocolException("Хост отозван или не найден.")
            {
                StatusCode = StatusCodes.Status403Forbidden,
            };
        }

        if (request.Version != host.DesiredVersion
            || !string.Equals(request.Hash, host.DesiredHash, StringComparison.OrdinalIgnoreCase))
        {
            throw new AgentProtocolException("Версия или хэш не совпадают.")
            {
                StatusCode = StatusCodes.Status409Conflict,
            };
        }
    }

    public async Task<IReadOnlyList<string>> GetOwnSubnetsAsync(Guid hostId, CancellationToken ct = default)
    {
        var state = await db.HostStates.AsNoTracking()
            .FirstOrDefaultAsync(s => s.HostId == hostId, ct)
            .ConfigureAwait(false);
        if (state is null || string.IsNullOrWhiteSpace(state.InterfacesJson))
        {
            return [];
        }

        try
        {
            var ifaces = JsonSerializer.Deserialize<List<HostInterfaceDto>>(state.InterfacesJson, JsonOptions) ?? [];
            var raw = ifaces
                .Where(i => !ContainerBridgeNames.IsContainerBridge(i.Name))
                .Select(i => $"{i.Address}/{i.PrefixLength}")
                .ToList();
            return DesiredStateCompiler.FilterOwnSubnets(raw);
        }
        catch
        {
            return [];
        }
    }

    public async Task<bool> ManagementAddressesEmptyAsync(CancellationToken ct = default)
    {
        var raw = await settings.GetStringAsync(SettingRegistry.ApplyManagementAddressesKey, ct)
            .ConfigureAwait(false);
        return string.IsNullOrWhiteSpace(raw);
    }

    private async Task<CompileInput> BuildCompileInputAsync(
        HostEntity host,
        EffectiveHostConfig cfg,
        IReadOnlyList<string> ownSubnets,
        CancellationToken ct)
    {
        var mgmtRaw = await settings.GetStringAsync(SettingRegistry.ApplyManagementAddressesKey, ct)
            .ConfigureAwait(false);
        CidrList.TryParse(mgmtRaw, out var mgmtAddrs, out _);
        var portsKey = host.OsFamily == OsFamily.Windows
            ? SettingRegistry.ApplyManagementPortsWindowsKey
            : SettingRegistry.ApplyManagementPortsKey;
        var portsRaw = await settings.GetStringAsync(portsKey, ct).ConfigureAwait(false);
        PortList.TryParse(portsRaw, out var ports, out _);

        return new CompileInput
        {
            InboundDefault = cfg.InboundDefault switch
            {
                InboundDefault.DenyOwnSubnet => InboundDefaultKind.DenyOwnSubnet,
                InboundDefault.DenyEverywhere => InboundDefaultKind.DenyEverywhere,
                _ => InboundDefaultKind.AsIs,
            },
            HostRules = cfg.ToCompilerDrafts(),
            ManagementAddresses = mgmtAddrs,
            ManagementPorts = ports,
            OwnSubnets = ownSubnets,
        };
    }

    public async Task<IReadOnlyList<ContainerPortMapDto>> GetContainerPortsAsync(
        Guid hostId,
        CancellationToken ct = default)
    {
        var state = await db.HostStates.AsNoTracking()
            .FirstOrDefaultAsync(s => s.HostId == hostId, ct)
            .ConfigureAwait(false);
        if (state is null || string.IsNullOrWhiteSpace(state.ContainerPortsJson))
        {
            return [];
        }

        try
        {
            return JsonSerializer.Deserialize<List<ContainerPortMapDto>>(state.ContainerPortsJson, JsonOptions)
                   ?? [];
        }
        catch
        {
            return [];
        }
    }

    internal static IReadOnlyList<ContainerPortPreview> BuildContainerPortPreview(
        CompileResult compiled,
        IReadOnlyList<ContainerPortMapDto> maps,
        InboundDefault inbound)
    {
        if (maps.Count == 0)
        {
            return [];
        }

        var allowPorts = new HashSet<(string Proto, int Port)>();
        if (compiled.Ok)
        {
            foreach (var r in compiled.Rules.Where(x => x.Kind == "host"
                                                       && string.Equals(x.Action, "Allow", StringComparison.OrdinalIgnoreCase)))
            {
                if (int.TryParse(r.Port, out var p) && p > 0)
                {
                    var proto = r.Protocol?.ToLowerInvariant() switch
                    {
                        "udp" => "udp",
                        _ => "tcp",
                    };
                    allowPorts.Add((proto, p));
                }
            }
        }

        var denyRu = inbound switch
        {
            InboundDefault.DenyOwnSubnet => "запрет из своей подсети (таблица mkfw / prerouting)",
            InboundDefault.DenyEverywhere => "запрет отовсюду (таблица mkfw / prerouting)",
            _ => "как есть (нет запрета MK FW на порт контейнера)",
        };

        return maps.Select(m =>
        {
            var proto = (m.Protocol ?? "tcp").ToLowerInvariant();
            var allowed = allowPorts.Contains((proto, m.HostPort));
            var effect = allowed
                ? $"разрешение {proto.ToUpperInvariant()} на порт хоста {m.HostPort} (prerouting до DNAT) → {m.ContainerAddress}:{m.ContainerPort}"
                : denyRu;
            return new ContainerPortPreview(
                $"{m.HostPort} → {m.ContainerAddress}:{m.ContainerPort}",
                proto.ToUpperInvariant(),
                effect);
        }).ToList();
    }

    private async Task<HostEntity> RequireHostAsync(Guid hostId, CancellationToken ct)
    {
        var host = await db.Hosts.FirstOrDefaultAsync(h => h.Id == hostId, ct).ConfigureAwait(false);
        if (host is null)
        {
            throw new InvalidOperationException("Хост не найден.");
        }

        if (host.IsRevoked)
        {
            throw new InvalidOperationException("Хост отозван.");
        }

        return host;
    }

    private static void ValidateDraft(HostRuleDraft draft)
    {
        ArgumentNullException.ThrowIfNull(draft);
        if (draft.Direction == RuleDirection.Out)
        {
            throw new ArgumentOutOfRangeException(
                null,
                "Исходящие правила пока недоступны (исходящие — в следующем этапе).");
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

    private static HostRuleDirection MapDir(RuleDirection d) =>
        d == RuleDirection.Out ? HostRuleDirection.Out : HostRuleDirection.In;

    private static HostRuleAction MapAct(RuleAction a) =>
        a == RuleAction.Deny ? HostRuleAction.Deny : HostRuleAction.Allow;

    private static HostRuleProtocol MapProto(RuleProtocol p) => p switch
    {
        RuleProtocol.Udp => HostRuleProtocol.Udp,
        RuleProtocol.Icmp => HostRuleProtocol.Icmp,
        RuleProtocol.Any => HostRuleProtocol.Any,
        _ => HostRuleProtocol.Tcp,
    };

    private static string InboundRu(InboundDefault inbound) => inbound switch
    {
        InboundDefault.DenyOwnSubnet => "Запретить из своей подсети",
        InboundDefault.DenyEverywhere => "Запретить отовсюду",
        _ => "Как есть",
    };

    private static string? Truncate(string? value, int max) =>
        value is null ? null : value.Length <= max ? value : value[..max];
}

public sealed record ContainerPortPreview(string Mapping, string Protocol, string EffectRu);

public sealed record WindowsProfilePreview(
    string Name,
    bool Enabled,
    string DefaultInbound,
    string DefaultOutbound);

public sealed record WindowsGpoBlockInfo(bool Blocked, string? ReasonRu)
{
    public static WindowsGpoBlockInfo None { get; } = new(false, null);
}

public sealed record ApplyPreview(
    CompileResult Result,
    IReadOnlyList<string> OwnSubnets,
    IReadOnlyList<ContainerPortPreview> ContainerPorts,
    string? NftText,
    IReadOnlyList<string> FirewalldWarnings,
    IReadOnlyList<WindowsFirewallRuleSpec> WindowsRules,
    IReadOnlyList<WindowsProfilePreview> ProfilesNow,
    IReadOnlyList<WindowsProfilePreview> ProfilesAfter,
    WindowsGpoBlockInfo GpoBlock,
    EffectiveHostConfig? Effective = null);
