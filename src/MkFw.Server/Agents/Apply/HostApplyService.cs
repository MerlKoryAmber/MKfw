using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using MkFw.Contracts.Agent;
using MkFw.Contracts.Apply;
using MkFw.Server.Audit;
using MkFw.Server.Auth;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;
using MkFw.Server.Settings;
using MkFw.Server.Users;
using HostEntity = MkFw.Server.Data.Entities.Host;

namespace MkFw.Server.Agents.Apply;

public sealed partial class HostApplyService(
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
        await ActorGuard.RequirePermissionAsync(db, actorLogin, actorRole, PanelPermissions.HostsEdit, ct).ConfigureAwait(false);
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
        await ActorGuard.RequirePermissionAsync(db, actorLogin, actorRole, PanelPermissions.HostsEdit, ct).ConfigureAwait(false);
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
        await ActorGuard.RequirePermissionAsync(db, actorLogin, actorRole, PanelPermissions.HostsEdit, ct).ConfigureAwait(false);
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
        await ActorGuard.RequirePermissionAsync(db, actorLogin, actorRole, PanelPermissions.HostsEdit, ct).ConfigureAwait(false);
        var host = await RequireHostAsync(hostId, ct).ConfigureAwait(false);
        // при наследовании Mode — лишь последнее явное значение: совпадение ещё не значит, что режим уже такой
        if (!host.ModeInherited && host.Mode == mode && mode == HostMode.Enforce
            && host.ApplyStatus != ApplyStatus.PendingClear)
        {
            return;
        }

        if (!host.ModeInherited && host.Mode == mode && mode == HostMode.MonitorOnly
            && host.ApplyStatus is ApplyStatus.PendingClear or ApplyStatus.Cleared or ApplyStatus.None)
        {
            return;
        }

        // Enforce — блок при GPO на Windows; до правки хоста: иначе следующий SaveChanges в этом же
        // контексте молча сохранил бы отклонённый режим
        if (mode == HostMode.Enforce)
        {
            var gpo = await GetWindowsGpoBlockAsync(hostId, ct).ConfigureAwait(false);
            if (gpo.Blocked)
            {
                throw new InvalidOperationException(gpo.ReasonRu
                    ?? "Локальные правила файрвола запрещены групповой политикой домена");
            }
        }

        var (oldMode, oldInherited) = (host.Mode, host.ModeInherited);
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

        // Enforce — набор ставится снова (compile → Pending); режим сохраняется вместе с набором или никак
        try
        {
            await RequestApplyCoreAsync(host, actorLogin, ct).ConfigureAwait(false);
        }
        catch (InvalidOperationException)
        {
            (host.Mode, host.ModeInherited) = (oldMode, oldInherited);
            throw;
        }

        await audit.WriteAsync(
                actorLogin,
                AuditActions.HostModeChange,
                hostId.ToString("D"),
                before: before,
                after: AuditDisplay.ModeRu(mode),
                cancellationToken: ct)
            .ConfigureAwait(false);
    }

    public async Task SetModeInheritedAsync(
        Guid hostId,
        bool inherited,
        string actorLogin,
        UserRole actorRole,
        CancellationToken ct = default)
    {
        await ActorGuard.RequirePermissionAsync(db, actorLogin, actorRole, PanelPermissions.HostsEdit, ct).ConfigureAwait(false);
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
        await ActorGuard.RequirePermissionAsync(db, actorLogin, actorRole, PanelPermissions.HostsEdit, ct).ConfigureAwait(false);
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
        await ActorGuard.RequirePermissionAsync(db, actorLogin, actorRole, PanelPermissions.HostsEdit, ct).ConfigureAwait(false);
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

    /// <summary>Компиляция без Preview (карта/сводка) — без nft/Windows-развёртки.</summary>
    public async Task<CompileResult> CompileCoverageAsync(
        HostEntity host,
        EffectiveHostConfig cfg,
        IReadOnlyList<string> ownSubnets,
        CancellationToken ct = default)
    {
        var input = await BuildCompileInputAsync(host, cfg, ownSubnets, ct).ConfigureAwait(false);
        return DesiredStateCompiler.Compile(input);
    }

    /// <summary>Общие адреса/порты управления — один раз на построение карты.</summary>
    public async Task<(IReadOnlyList<string> Addresses, IReadOnlyList<string> PortsLinux, IReadOnlyList<string> PortsWindows)>
        GetManagementCompilePartsAsync(CancellationToken ct = default)
    {
        var mgmtRaw = await settings.GetStringAsync(SettingRegistry.ApplyManagementAddressesKey, ct)
            .ConfigureAwait(false);
        CidrList.TryParse(mgmtRaw, out var mgmtAddrs, out _);
        var linuxRaw = await settings.GetStringAsync(SettingRegistry.ApplyManagementPortsKey, ct)
            .ConfigureAwait(false);
        PortList.TryParse(linuxRaw, out var linuxPorts, out _);
        var winRaw = await settings.GetStringAsync(SettingRegistry.ApplyManagementPortsWindowsKey, ct)
            .ConfigureAwait(false);
        PortList.TryParse(winRaw, out var winPorts, out _);
        return (mgmtAddrs, linuxPorts, winPorts);
    }

    public CompileResult CompileCoverageWithParts(
        HostEntity host,
        EffectiveHostConfig cfg,
        IReadOnlyList<string> ownSubnets,
        IReadOnlyList<string> managementAddresses,
        IReadOnlyList<string> portsLinux,
        IReadOnlyList<string> portsWindows)
    {
        var ports = host.OsFamily == OsFamily.Windows ? portsWindows : portsLinux;
        var input = new CompileInput
        {
            InboundDefault = cfg.InboundDefault switch
            {
                InboundDefault.DenyOwnSubnet => InboundDefaultKind.DenyOwnSubnet,
                InboundDefault.DenyEverywhere => InboundDefaultKind.DenyEverywhere,
                _ => InboundDefaultKind.AsIs,
            },
            HostRules = cfg.ToCompilerDrafts(),
            ManagementAddresses = managementAddresses,
            ManagementPorts = ports,
            OwnSubnets = ownSubnets,
        };
        return DesiredStateCompiler.Compile(input);
    }

    private async Task<CompileInput> BuildCompileInputAsync(
        HostEntity host,
        EffectiveHostConfig cfg,
        IReadOnlyList<string> ownSubnets,
        CancellationToken ct)
    {
        var (mgmtAddrs, linuxPorts, winPorts) = await GetManagementCompilePartsAsync(ct).ConfigureAwait(false);
        var ports = host.OsFamily == OsFamily.Windows ? winPorts : linuxPorts;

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

        HostApprovalGate.EnsureApprovedForPanelOps(host);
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

