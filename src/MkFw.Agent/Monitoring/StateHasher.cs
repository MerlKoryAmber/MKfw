using MkFw.Contracts.Agent;

namespace MkFw.Agent.Monitoring;

public static class StateHasher
{
    public static string RulesHash(FirewallPayload firewall)
    {
        var rules = (firewall.Rules ?? [])
            .OrderBy(r => StableJsonHash.CanonicalJson(r), StringComparer.Ordinal)
            .ToList();

        return StableJsonHash.Sha256Hex(new
        {
            rules,
            rawText = firewall.RawText,
            detailJson = firewall.DetailJson,
        });
    }

    public static string PortsHash(IReadOnlyList<ListeningPortDto> ports)
    {
        var sorted = ports
            .OrderBy(p => StableJsonHash.CanonicalJson(p), StringComparer.Ordinal)
            .ToList();
        return StableJsonHash.Sha256Hex(sorted);
    }
}
