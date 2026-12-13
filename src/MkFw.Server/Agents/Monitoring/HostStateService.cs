using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using MkFw.Contracts.Agent;
using MkFw.Contracts.Apply;
using MkFw.Server.Audit;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;

namespace MkFw.Server.Agents.Monitoring;

public sealed class HostStateService(MkFwDbContext db, IAuditService audit)
{
    public const int MaxBodyBytes = 4 * 1024 * 1024;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true,
        DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull,
    };

    public async Task AcceptAsync(Guid hostId, AgentStateRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        var host = await db.Hosts.FirstOrDefaultAsync(h => h.Id == hostId, cancellationToken)
            .ConfigureAwait(false);
        if (host is null || host.IsRevoked)
        {
            throw new AgentProtocolException("Хост отозван или не найден.")
            {
                StatusCode = StatusCodes.Status403Forbidden,
            };
        }

        HostApprovalGate.EnsureApprovedForAgentOps(host);

        var backend = Truncate((request.Backend ?? string.Empty).Trim(), 64);
        if (string.IsNullOrWhiteSpace(backend))
        {
            throw new AgentProtocolException("Не указан бэкенд файрвола.")
            {
                StatusCode = StatusCodes.Status400BadRequest,
            };
        }

        var firewallJson = JsonSerializer.Serialize(request.Firewall ?? new FirewallPayload(), JsonOptions);
        var portsSorted = StateHashes.SortPorts(request.ListeningPorts);
        var portsJson = JsonSerializer.Serialize(portsSorted, JsonOptions);
        var interfaces = StateHashes.NormalizeInterfaces(request.Interfaces);
        var interfacesJson = JsonSerializer.Serialize(interfaces, JsonOptions);
        var containerPorts = (request.ContainerPorts ?? [])
            .OrderBy(p => p.Protocol, StringComparer.OrdinalIgnoreCase)
            .ThenBy(p => p.HostPort)
            .ThenBy(p => p.ContainerAddress, StringComparer.Ordinal)
            .ToList();
        var containerPortsJson = JsonSerializer.Serialize(containerPorts, JsonOptions);

        var rulesForHash = NormalizeFirewallForHash(request.Firewall);
        var rulesHash = StableJsonHash.Sha256Hex(rulesForHash);
        // порты + интерфейсы: смена интерфейсов тоже вызывает повторную отправку снимка
        var portsHash = StateHashes.PortsAndInterfaces(request.ListeningPorts, request.Interfaces, request.ContainerPorts);

        var now = DateTimeOffset.UtcNow;
        var existing = await db.HostStates.FirstOrDefaultAsync(s => s.HostId == hostId, cancellationToken)
            .ConfigureAwait(false);

        var previousRulesJson = existing?.RulesJson;
        var previousHash = existing?.RulesHash;
        var isFirst = existing is null;
        var rulesChanged = previousHash is not null
                           && !string.Equals(previousHash, rulesHash, StringComparison.OrdinalIgnoreCase);

        if (existing is null)
        {
            db.HostStates.Add(new HostState
            {
                HostId = hostId,
                Backend = backend,
                RulesJson = firewallJson,
                RulesHash = rulesHash,
                PortsJson = portsJson,
                PortsHash = portsHash,
                InterfacesJson = interfacesJson,
                ContainerPortsJson = containerPortsJson,
                CollectedAtUtc = request.CollectedAtUtc.ToUniversalTime(),
                ReceivedAtUtc = now,
            });
        }
        else
        {
            existing.Backend = backend;
            existing.RulesJson = firewallJson;
            existing.RulesHash = rulesHash;
            existing.PortsJson = portsJson;
            existing.PortsHash = portsHash;
            existing.InterfacesJson = interfacesJson;
            existing.ContainerPortsJson = containerPortsJson;
            existing.CollectedAtUtc = request.CollectedAtUtc.ToUniversalTime();
            existing.ReceivedAtUtc = now;
        }

        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);

        if (isFirst)
        {
            await audit.WriteAsync(
                    "agent",
                    AuditActions.HostRulesReceived,
                    hostId.ToString("D"),
                    after: $"бэкенд {backend}, правил {CountRules(request.Firewall)}",
                    cancellationToken: cancellationToken)
                .ConfigureAwait(false);
        }
        else if (rulesChanged)
        {
            var diff = RuleDiff.Compare(previousRulesJson, firewallJson);
            if (diff.IsEmpty)
            {
                return;
            }

            var sb = new StringBuilder();
            sb.Append($"добавлено {diff.Added}, удалено {diff.Removed}, изменено {diff.Changed}");
            if (diff.DescriptionsRu.Count > 0)
            {
                sb.Append(": ").Append(string.Join("; ", diff.DescriptionsRu));
            }

            await audit.WriteAsync(
                    "agent",
                    AuditActions.HostRulesChanged,
                    hostId.ToString("D"),
                    after: Truncate(sb.ToString(), 4000),
                    cancellationToken: cancellationToken)
                .ConfigureAwait(false);
        }
    }

    public async Task<(string? RulesHash, string? PortsHash)> GetHashesAsync(
        Guid hostId,
        CancellationToken cancellationToken)
    {
        var row = await db.HostStates.AsNoTracking()
            .Where(s => s.HostId == hostId)
            .Select(s => new { s.RulesHash, s.PortsHash })
            .FirstOrDefaultAsync(cancellationToken)
            .ConfigureAwait(false);
        return row is null ? (null, null) : (row.RulesHash, row.PortsHash);
    }

    public async Task<HostState?> GetAsync(Guid hostId, CancellationToken cancellationToken = default) =>
        await db.HostStates.AsNoTracking().FirstOrDefaultAsync(s => s.HostId == hostId, cancellationToken)
            .ConfigureAwait(false);

    private static object NormalizeFirewallForHash(FirewallPayload? firewall)
    {
        if (firewall is null)
        {
            return new { rules = Array.Empty<object>(), rawText = (string?)null, detailJson = (string?)null };
        }

        // контейнерные зоны/политики не в хэше (появление docker в activeZones — не изменение правил хоста)
        var rules = FirewallRuleFilters.WithoutContainerZones(firewall.Rules)
            .OrderBy(r => StableJsonHash.CanonicalJson(r), StringComparer.Ordinal)
            .ToList();

        return new
        {
            rules,
            rawText = firewall.RawText,
            detailJson = NormalizeDetailForHash(firewall.DetailJson),
        };
    }

    /// <summary>Только backend + defaultZone — без activeZones (docker/podman).</summary>
    private static string? NormalizeDetailForHash(string? detailJson)
    {
        if (string.IsNullOrWhiteSpace(detailJson))
        {
            return null;
        }

        try
        {
            using var doc = JsonDocument.Parse(detailJson);
            var root = doc.RootElement;
            var backend = root.TryGetProperty("backend", out var b) ? b.GetString() : null;
            var def = root.TryGetProperty("defaultZone", out var d) ? d.GetString() : null;
            return JsonSerializer.Serialize(new { backend, defaultZone = def }, JsonOptions);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static int CountRules(FirewallPayload? firewall) => firewall?.Rules?.Count ?? 0;

    private static string Truncate(string value, int max) =>
        value.Length <= max ? value : value[..max];
}
