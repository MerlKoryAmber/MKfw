using System.Text.Json;
using MkFw.Contracts.Agent;

namespace MkFw.Server.Agents.Monitoring;

public static class RuleDiff
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
    };

    public sealed record Result(
        int Added,
        int Removed,
        int Changed,
        bool MetaChanged,
        IReadOnlyList<string> DescriptionsRu)
    {
        public bool IsEmpty => Added == 0 && Removed == 0 && Changed == 0 && !MetaChanged;
    }

    public static Result Compare(string? previousRulesJson, string newRulesJson)
    {
        var oldPayload = ParsePayload(previousRulesJson);
        var newPayload = ParsePayload(newRulesJson);
        var oldRules = oldPayload.Rules?.ToList() ?? [];
        var newRules = newPayload.Rules?.ToList() ?? [];

        var oldByIdentity = oldRules.GroupBy(IdentityKey).ToDictionary(g => g.Key, g => g.First(), StringComparer.Ordinal);
        var newByIdentity = newRules.GroupBy(IdentityKey).ToDictionary(g => g.Key, g => g.First(), StringComparer.Ordinal);

        var added = new List<FirewallRuleDto>();
        var removed = new List<FirewallRuleDto>();
        var changed = new List<(FirewallRuleDto Old, FirewallRuleDto New)>();

        foreach (var (key, nr) in newByIdentity)
        {
            if (!oldByIdentity.TryGetValue(key, out var or))
            {
                added.Add(nr);
            }
            else if (!ContentEquals(or, nr))
            {
                changed.Add((or, nr));
            }
        }

        foreach (var (key, or) in oldByIdentity)
        {
            if (!newByIdentity.ContainsKey(key))
            {
                removed.Add(or);
            }
        }

        var metaChanged = !string.Equals(oldPayload.RawText, newPayload.RawText, StringComparison.Ordinal)
                          || !string.Equals(oldPayload.DetailJson, newPayload.DetailJson, StringComparison.Ordinal);

        var descriptions = new List<string>();
        foreach (var r in added.Take(20))
        {
            descriptions.Add("+ " + Describe(r));
        }

        var room = 20 - descriptions.Count;
        foreach (var r in removed.Take(Math.Max(0, room)))
        {
            descriptions.Add("− " + Describe(r));
        }

        room = 20 - descriptions.Count;
        foreach (var (o, n) in changed.Take(Math.Max(0, room)))
        {
            descriptions.Add("~ " + Describe(n) + $" (было: {DescribeShort(o)})");
        }

        if (metaChanged && descriptions.Count < 20)
        {
            descriptions.Add("изменены общие параметры");
        }

        return new Result(added.Count, removed.Count, changed.Count, metaChanged, descriptions);
    }

    private static FirewallPayload ParsePayload(string? json)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return new FirewallPayload { Rules = [] };
        }

        try
        {
            return JsonSerializer.Deserialize<FirewallPayload>(json, JsonOptions)
                   ?? new FirewallPayload { Rules = [] };
        }
        catch (JsonException)
        {
            return new FirewallPayload { Rules = [] };
        }
    }

    /// <summary>Идентичность правила без Enabled/Action/Extra — чтобы включение считалось «изменено».</summary>
    private static string IdentityKey(FirewallRuleDto r) =>
        string.Join('|',
            r.Name ?? "",
            r.Direction,
            r.Protocol ?? "",
            r.LocalPorts ?? "",
            r.RemotePorts ?? "",
            r.LocalAddresses ?? "",
            r.RemoteAddresses ?? "",
            r.Application ?? "",
            r.Service ?? "",
            r.ProfileOrZone ?? "");

    private static bool ContentEquals(FirewallRuleDto a, FirewallRuleDto b) =>
        a.Enabled == b.Enabled
        && string.Equals(a.Action, b.Action, StringComparison.Ordinal)
        && string.Equals(a.Extra ?? "", b.Extra ?? "", StringComparison.Ordinal)
        && string.Equals(a.Group ?? "", b.Group ?? "", StringComparison.Ordinal)
        && string.Equals(a.Source ?? "", b.Source ?? "", StringComparison.Ordinal);

    private static string Describe(FirewallRuleDto r)
    {
        var name = string.IsNullOrWhiteSpace(r.Name) ? "без имени" : r.Name;
        var dir = DirRu(r.Direction);
        var act = ActRu(r.Action);
        var proto = string.IsNullOrWhiteSpace(r.Protocol) ? "" : $" {r.Protocol}";
        var ports = string.IsNullOrWhiteSpace(r.LocalPorts) ? "" : $" порты {r.LocalPorts}";
        var en = r.Enabled ? "" : " (выкл.)";
        return $"{name}: {dir}, {act}{proto}{ports}{en}";
    }

    private static string DescribeShort(FirewallRuleDto r) =>
        $"{ActRu(r.Action)}{(r.Enabled ? "" : ", выкл.")}";

    private static string DirRu(string? d) => d switch
    {
        "In" or "Inbound" => "вход",
        "Out" or "Outbound" => "выход",
        "Forward" => "транзит",
        "Unknown" => "—",
        _ => string.IsNullOrWhiteSpace(d) ? "—" : d,
    };

    private static string ActRu(string? a) => a switch
    {
        "Allow" or "ACCEPT" or "accept" => "разрешить",
        "Block" or "DROP" or "drop" => "запретить",
        "Reject" or "REJECT" or "reject" or "%%REJECT%%" => "отклонить",
        "default" or "DEFAULT" => "по умолчанию (отклонить)",
        "Unknown" => "—",
        _ => string.IsNullOrWhiteSpace(a) ? "—" : a,
    };
}
