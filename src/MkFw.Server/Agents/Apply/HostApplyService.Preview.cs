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

        var profiles = host.OsFamily == OsFamily.Windows
            ? await ReadWindowsProfilesAsync(hostId, ct).ConfigureAwait(false)
            : [];
        var warnings = host.OsFamily == OsFamily.Linux
            ? await BuildFirewalldAllowWarningsAsync(hostId, compiled, ct).ConfigureAwait(false)
            : await BuildWindowsWarningsAsync(hostId, cfg, profiles, ct).ConfigureAwait(false);
        return new ApplyPreview(compiled, own, previewPorts, nftText, warnings, profiles, cfg);
    }

    private async Task<IReadOnlyList<string>> BuildWindowsWarningsAsync(
        Guid hostId,
        EffectiveHostConfig cfg,
        IReadOnlyList<WindowsProfilePreview> profiles,
        CancellationToken ct)
    {
        var warnings = new List<string>();
        var on = profiles.Where(p => p.Enabled).Select(p => p.NameRu).ToList();
        if (on.Count > 0)
        {
            warnings.Add(
                $"Файрвол Windows на хосте включён ({string.Join(", ", on)}): порт, который он закрывает, правила MK FW не откроют. " +
                "Агент выключает его локальной политикой; если он остался включён — его держит политика домена.");
        }

        if (cfg.InboundDefault == InboundDefault.AsIs
            && await settings.GetStringAsync(SettingRegistry.ApplyWindowsAsIsKey, ct).ConfigureAwait(false)
            == WindowsAsIsBehavior.Warn)
        {
            var ports = await ReadOpenPortsAsync(hostId, ct).ConfigureAwait(false);
            warnings.Add(
                "«Входящие: как есть»: файрвол Windows выключен, поэтому открыто всё, что не запрещено правилами. " +
                (ports.Count == 0 ? "Список портов ещё не получен от агента." : "Хост слушает: " + string.Join(", ", ports) + "."));
        }

        return warnings;
    }

    private async Task<IReadOnlyList<string>> ReadOpenPortsAsync(Guid hostId, CancellationToken ct)
    {
        const int max = 40;
        var json = await db.HostStates.AsNoTracking()
            .Where(s => s.HostId == hostId)
            .Select(s => s.PortsJson)
            .FirstOrDefaultAsync(ct)
            .ConfigureAwait(false);
        if (string.IsNullOrWhiteSpace(json))
        {
            return [];
        }

        List<string> all;
        try
        {
            all = (JsonSerializer.Deserialize<List<ListeningPortDto>>(json, JsonOptions) ?? [])
                .Where(p => !(System.Net.IPAddress.TryParse(p.Address, out var ip) && System.Net.IPAddress.IsLoopback(ip)))
                .Select(p => (Proto: p.Protocol.ToUpperInvariant(), p.Port))
                .Distinct()
                .OrderBy(p => p.Proto, StringComparer.Ordinal)
                .ThenBy(p => p.Port)
                .Select(p => $"{p.Proto} {p.Port}")
                .ToList();
        }
        catch (JsonException)
        {
            return [];
        }

        return all.Count <= max ? all : [.. all.Take(max), $"и ещё {all.Count - max}"];
    }

    private async Task<IReadOnlyList<WindowsProfilePreview>> ReadWindowsProfilesAsync(Guid hostId, CancellationToken ct)
    {
        var json = await db.HostStates.AsNoTracking()
            .Where(s => s.HostId == hostId)
            .Select(s => s.RulesJson)
            .FirstOrDefaultAsync(ct)
            .ConfigureAwait(false);
        if (string.IsNullOrWhiteSpace(json))
        {
            return [];
        }

        try
        {
            var payload = JsonSerializer.Deserialize<FirewallPayload>(json, JsonOptions);
            if (string.IsNullOrWhiteSpace(payload?.DetailJson))
            {
                return [];
            }

            using var doc = JsonDocument.Parse(payload.DetailJson);
            return doc.RootElement.TryGetProperty("profiles", out var profiles) && profiles.ValueKind == JsonValueKind.Object
                ? profiles.EnumerateObject()
                    .Select(p => new WindowsProfilePreview(
                        p.Name,
                        p.Value.TryGetProperty("enabled", out var en) && en.ValueKind == JsonValueKind.True))
                    .ToList()
                : [];
        }
        catch (JsonException)
        {
            return [];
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

