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
public sealed partial class HostApplyService
{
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
}

