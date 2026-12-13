using MkFw.Server.Data.Entities;

namespace MkFw.Server.Agents.Apply;

public static class NetObjectDisplay
{
    public static string ProtoRu(HostRuleProtocol p) => p switch
    {
        HostRuleProtocol.Udp => "UDP",
        HostRuleProtocol.Icmp => "ICMP",
        HostRuleProtocol.Any => "Любой",
        _ => "TCP",
    };

    public static string ProtoRu(string? protocol) => protocol switch
    {
        "Udp" or "UDP" or "udp" => "UDP",
        "Icmp" or "ICMP" or "icmp" => "ICMP",
        "Any" or "ANY" or "any" => "Любой",
        "Tcp" or "TCP" or "tcp" => "TCP",
        _ => string.IsNullOrWhiteSpace(protocol) ? "—" : protocol,
    };

    public static string ServiceLabel(NetObject? obj, string? fallbackPorts = null)
    {
        if (obj is null)
        {
            return string.IsNullOrWhiteSpace(fallbackPorts) ? "—" : fallbackPorts;
        }

        if (NetObjectValue.TryParseService(obj.Value, out var proto, out var ports, out _))
        {
            var portsPart = string.IsNullOrWhiteSpace(ports) ? "" : $" {ports}";
            return $"{obj.Name} ({ProtoRu(proto)}{portsPart})";
        }

        return $"{obj.Name} ({obj.Value})";
    }

    public static string AddressLabel(NetObject? obj, string? fallback = null)
    {
        if (obj is null)
        {
            return string.IsNullOrWhiteSpace(fallback) ? "любой" : fallback;
        }

        return $"{obj.Name} ({obj.Value})";
    }
}
