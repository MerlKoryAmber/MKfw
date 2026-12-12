using System.Text.Json;
using MkFw.Contracts.Agent;
using MkFw.Contracts.Apply;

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
        // свои правила MK FW и контейнерные зоны не считаем изменением «правил хоста»
        var oldRules = FirewallRuleFilters.WithoutContainerZones(oldPayload.Rules)
            .Where(r => !IsOwnMkFw(r)).ToList();
        var newRules = FirewallRuleFilters.WithoutContainerZones(newPayload.Rules)
            .Where(r => !IsOwnMkFw(r)).ToList();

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

        var metaChanged = !string.Equals(
                               NormalizeMeta(oldPayload),
                               NormalizeMeta(newPayload),
                               StringComparison.Ordinal);

        var descriptions = new List<string>();
        foreach (var r in added.Take(20))
        {
            descriptions.Add("+ " + FirewallRuleDescribe.Describe(r));
        }

        var room = 20 - descriptions.Count;
        foreach (var r in removed.Take(Math.Max(0, room)))
        {
            descriptions.Add("− " + FirewallRuleDescribe.Describe(r));
        }

        room = 20 - descriptions.Count;
        foreach (var (o, n) in changed.Take(Math.Max(0, room)))
        {
            descriptions.Add(DescribeChange(o, n));
        }

        if (metaChanged && descriptions.Count < 20)
        {
            descriptions.Add("изменены общие параметры");
        }

        return new Result(added.Count, removed.Count, changed.Count, metaChanged, descriptions);
    }

    /// <summary>
    /// Ключ: зона/группа + имя + направление; для rich — полный нормализованный текст.
    /// </summary>
    internal static string IdentityKey(FirewallRuleDto r)
    {
        var zone = r.ProfileOrZone ?? "";
        var group = r.Group ?? "";
        var name = r.Name ?? "";
        var dir = r.Direction ?? "";

        if (IsRich(r))
        {
            return string.Join('|', zone, group, name, dir, NormalizeRich(r.Extra));
        }

        // зона/группа + имя + направление (+ протокол/приложение/служба — не порты: порты → «изменено»)
        return string.Join('|',
            zone,
            group,
            name,
            dir,
            r.Protocol ?? "",
            r.Application ?? "",
            r.Service ?? "");
    }

    private static bool IsOwnMkFw(FirewallRuleDto r) =>
        string.Equals(r.Source, "MkFw", StringComparison.OrdinalIgnoreCase)
        || string.Equals(r.Group, "MKFW", StringComparison.Ordinal)
        || string.Equals(r.ProfileOrZone, "mkfw", StringComparison.OrdinalIgnoreCase)
        || NftRulesetBuilder.IsMkFwComment(r.Extra)
        || NftRulesetBuilder.IsMkFwComment(r.Name);

    private static bool IsRich(FirewallRuleDto r) =>
        string.Equals(r.Name, "rich", StringComparison.OrdinalIgnoreCase)
        || (!string.IsNullOrWhiteSpace(r.Extra) && r.Extra.Contains("rule ", StringComparison.Ordinal));

    private static string NormalizeRich(string? extra) =>
        string.IsNullOrWhiteSpace(extra) ? "" : string.Join(' ', extra.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));

    private static bool ContentEquals(FirewallRuleDto a, FirewallRuleDto b) =>
        a.Enabled == b.Enabled
        && string.Equals(a.Action, b.Action, StringComparison.Ordinal)
        && string.Equals(a.Group ?? "", b.Group ?? "", StringComparison.Ordinal)
        && string.Equals(a.Source ?? "", b.Source ?? "", StringComparison.Ordinal)
        && string.Equals(a.LocalPorts ?? "", b.LocalPorts ?? "", StringComparison.Ordinal)
        && string.Equals(a.RemotePorts ?? "", b.RemotePorts ?? "", StringComparison.Ordinal)
        && string.Equals(a.LocalAddresses ?? "", b.LocalAddresses ?? "", StringComparison.Ordinal)
        && string.Equals(a.RemoteAddresses ?? "", b.RemoteAddresses ?? "", StringComparison.Ordinal)
        // Extra для rich уже в IdentityKey; для прочих — в содержимом
        && (IsRich(a) || string.Equals(a.Extra ?? "", b.Extra ?? "", StringComparison.Ordinal));

    private static string DescribeChange(FirewallRuleDto o, FirewallRuleDto n)
    {
        var fields = DiffFields(o, n).Take(3).ToList();
        var label = FirewallRuleDescribe.Describe(n);
        if (fields.Count == 0)
        {
            return "~ " + label;
        }

        return "~ " + label + ": " + string.Join(", ", fields);
    }

    private static IEnumerable<string> DiffFields(FirewallRuleDto o, FirewallRuleDto n)
    {
        if (o.Enabled != n.Enabled)
        {
            yield return $"{EnabledRu(o.Enabled)} → {EnabledRu(n.Enabled)}";
        }

        if (!string.Equals(o.Action, n.Action, StringComparison.Ordinal))
        {
            yield return $"действие: {ActRu(o.Action)} → {ActRu(n.Action)}";
        }

        if (!string.Equals(o.Source ?? "", n.Source ?? "", StringComparison.Ordinal))
        {
            yield return $"источник: {SourceRu(o.Source)} → {SourceRu(n.Source)}";
        }

        if (!string.Equals(o.LocalPorts ?? "", n.LocalPorts ?? "", StringComparison.Ordinal))
        {
            yield return $"порты: {Disp(o.LocalPorts)} → {Disp(n.LocalPorts)}";
        }

        if (!string.Equals(o.RemotePorts ?? "", n.RemotePorts ?? "", StringComparison.Ordinal))
        {
            yield return $"удалённые порты: {Disp(o.RemotePorts)} → {Disp(n.RemotePorts)}";
        }

        if (!string.Equals(o.LocalAddresses ?? "", n.LocalAddresses ?? "", StringComparison.Ordinal)
            || !string.Equals(o.RemoteAddresses ?? "", n.RemoteAddresses ?? "", StringComparison.Ordinal))
        {
            yield return $"адреса: {Disp(o.RemoteAddresses ?? o.LocalAddresses)} → {Disp(n.RemoteAddresses ?? n.LocalAddresses)}";
        }

        if (!string.Equals(o.Group ?? "", n.Group ?? "", StringComparison.Ordinal))
        {
            yield return $"группа: {Disp(o.Group)} → {Disp(n.Group)}";
        }
    }

    private static string NormalizeMeta(FirewallPayload payload)
    {
        // activeZones с docker/podman не участвуют — только backend + defaultZone
        if (string.IsNullOrWhiteSpace(payload.DetailJson) && string.IsNullOrWhiteSpace(payload.RawText))
        {
            return "";
        }

        try
        {
            using var doc = JsonDocument.Parse(string.IsNullOrWhiteSpace(payload.DetailJson) ? "{}" : payload.DetailJson);
            var root = doc.RootElement;
            var backend = root.TryGetProperty("backend", out var b) ? b.GetString() ?? "" : "";
            var def = root.TryGetProperty("defaultZone", out var d) ? d.GetString() ?? "" : "";
            return backend + "|" + def + "|" + (payload.RawText ?? "");
        }
        catch (JsonException)
        {
            return payload.RawText ?? "";
        }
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

    private static string EnabledRu(bool enabled) => enabled ? "включено" : "выключено";

    private static string SourceRu(string? s) => s switch
    {
        "Local" => "локальное",
        "Gpo" or "GPO" => "GPO",
        "MkFw" => "MK FW",
        "Other" => "другое",
        "Unknown" or null or "" => "—",
        _ => s,
    };

    private static string Disp(string? v) => string.IsNullOrWhiteSpace(v) ? "—" : v;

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
