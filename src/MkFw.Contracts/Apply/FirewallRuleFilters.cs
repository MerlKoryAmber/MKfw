using MkFw.Contracts.Agent;

namespace MkFw.Contracts.Apply;

/// <summary>Фильтры правил снимка: контейнерные зоны/политики не в хэше и не в diff журнала.</summary>
public static class FirewallRuleFilters
{
    public static bool IsContainerZoneOrPolicy(FirewallRuleDto r)
    {
        var zone = r.ProfileOrZone ?? "";
        if (IsContainerName(zone))
        {
            return true;
        }

        var name = r.Name ?? "";
        return IsContainerName(name);
    }

    public static bool IsContainerName(string? name)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            return false;
        }

        var n = name.Trim();
        return n.Contains("docker", StringComparison.OrdinalIgnoreCase)
               || n.Contains("podman", StringComparison.OrdinalIgnoreCase)
               || n.Contains("forwarding", StringComparison.OrdinalIgnoreCase)
               || n.StartsWith("cni-", StringComparison.OrdinalIgnoreCase)
               || ContainerBridgeNames.IsContainerBridge(n);
    }

    public static IReadOnlyList<FirewallRuleDto> WithoutContainerZones(IEnumerable<FirewallRuleDto>? rules) =>
        (rules ?? []).Where(r => !IsContainerZoneOrPolicy(r)).ToList();
}
