using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using MkFw.Contracts.Agent;

namespace MkFw.Agent.Monitoring;

public static class StateHasher
{
    public static string RulesHash(FirewallPayload firewall)
    {
        var rules = (firewall.Rules ?? [])
            .OrderBy(r => Canonical(r, AgentHashJsonContext.Default.FirewallRuleDto), StringComparer.Ordinal)
            .ToList();

        var payload = new RulesHashInput
        {
            Rules = rules,
            RawText = firewall.RawText,
            DetailJson = firewall.DetailJson,
        };
        return Hash(payload, AgentHashJsonContext.Default.RulesHashInput);
    }

    public static string PortsHash(IReadOnlyList<ListeningPortDto> ports)
    {
        var sorted = ports
            .OrderBy(p => Canonical(p, AgentHashJsonContext.Default.ListeningPortDto), StringComparer.Ordinal)
            .ToList();
        return Hash(sorted, AgentHashJsonContext.Default.ListListeningPortDto);
    }

    public static string PortsAndInterfaces(
        IEnumerable<ListeningPortDto>? ports,
        IEnumerable<HostInterfaceDto>? interfaces,
        IEnumerable<ContainerPortMapDto>? containerPorts)
    {
        var payload = new PortsInterfacesHashInput
        {
            Ports = (ports ?? [])
                .OrderBy(p => Canonical(p, AgentHashJsonContext.Default.ListeningPortDto), StringComparer.Ordinal)
                .ToList(),
            Interfaces = StateHashes.NormalizeInterfaces(interfaces),
            ContainerPorts = (containerPorts ?? [])
                .OrderBy(c => Canonical(c, AgentHashJsonContext.Default.ContainerPortMapDto), StringComparer.Ordinal)
                .ToList(),
        };
        return Hash(payload, AgentHashJsonContext.Default.PortsInterfacesHashInput);
    }

    internal static string Canonical<T>(T value, JsonTypeInfo<T> info)
    {
        var node = JsonSerializer.SerializeToNode(value, info)
                   ?? throw new InvalidOperationException("Пустой JSON.");
        return StableJsonHash.CanonicalJson(node);
    }

    internal static string Hash<T>(T value, JsonTypeInfo<T> info)
    {
        var node = JsonSerializer.SerializeToNode(value, info)
                   ?? throw new InvalidOperationException("Пустой JSON.");
        return StableJsonHash.Sha256HexOfCanonical(StableJsonHash.CanonicalJson(node));
    }
}
