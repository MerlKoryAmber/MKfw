using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using MkFw.Contracts.Agent;

namespace MkFw.Agent.Apply;

/// <summary>
/// Таблица <c>inet mkfw</c>, как её печатает nft: по строке на цепочку и правило, без номеров и счётчиков.
/// Сверять можно только с тем, что прочитано сразу после записи: nft печатает не так, как записано (ADR-0009).
/// </summary>
public static partial class NftTableState
{
    /// <summary>null — таблицы нет.</summary>
    public static List<string>? Parse(string json)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return null;
        }

        using var doc = JsonDocument.Parse(json);
        var items = new List<string>();
        foreach (var item in doc.RootElement.GetProperty("nftables").EnumerateArray())
        {
            if (!item.TryGetProperty("metainfo", out _))
            {
                items.Add(Normalize(item));
            }
        }

        return items;
    }

    public static DriftCheck Compare(long version, IReadOnlyList<string> expected, IReadOnlyList<string>? actual)
    {
        if (actual is null)
        {
            var all = Describe(expected);
            return new DriftCheck(DriftStates.Drift, version)
            {
                Missing = all,
                Note = "Таблица inet mkfw удалена с хоста.",
                Fingerprint = "no-table",
            };
        }

        // без эталона (набор от старого агента) видно только, есть ли таблица
        if (expected.Count == 0 || expected.SequenceEqual(actual, StringComparer.Ordinal))
        {
            return new DriftCheck(DriftStates.Ok, version);
        }

        var missing = Except(expected, actual);
        var extra = Except(actual, expected);
        var notes = new List<string>();
        if (missing.Concat(extra).Any(x => !IsRule(x)))
        {
            notes.Add("Изменены цепочки таблицы inet mkfw.");
        }

        if (missing.Count == 0 && extra.Count == 0)
        {
            notes.Add("Изменён порядок правил.");
        }

        return new DriftCheck(DriftStates.Drift, version)
        {
            Missing = Describe(missing),
            Extra = Describe(extra),
            Note = notes.Count == 0 ? null : string.Join(' ', notes),
            Fingerprint = DriftCheck.Hash(actual),
        };
    }

    private static List<string> Except(IReadOnlyList<string> from, IReadOnlyList<string> what)
    {
        var rest = what.GroupBy(x => x, StringComparer.Ordinal).ToDictionary(g => g.Key, g => g.Count(), StringComparer.Ordinal);
        var result = new List<string>();
        foreach (var x in from)
        {
            if (rest.TryGetValue(x, out var n) && n > 0)
            {
                rest[x] = n - 1;
            }
            else
            {
                result.Add(x);
            }
        }

        return result;
    }

    private static bool IsRule(string item) => item.StartsWith("{\"rule\":", StringComparison.Ordinal);

    private static IReadOnlyList<FirewallRuleDto> Describe(IEnumerable<string> items) =>
        items.Where(IsRule)
            .Select(x => (Rule: (Monitoring.NftJsonParser.Parse("{\"nftables\":[" + x + "]}").Rules ?? []).FirstOrDefault(), Json: x))
            .Where(x => x.Rule is not null)
            .Select(x => new FirewallRuleDto
            {
                Name = x.Rule!.Name,
                Direction = x.Rule.Direction,
                Action = x.Rule.Action,
                Protocol = x.Rule.Protocol,
                LocalPorts = Short(x.Rule.LocalPorts),
                RemoteAddresses = Source(x.Json),
                ProfileOrZone = x.Rule.ProfileOrZone,
                Extra = x.Rule.Extra,
            })
            .ToList();

    /// <summary>Одно правило контейнеров может нести сотни портов: для показа хватит начала.</summary>
    private static string? Short(string? ports) => ports is { Length: > 200 } ? ports[..ports.LastIndexOf(',', 200)] + "…" : ports;

    private static string? Source(string json)
    {
        var m = SourcePattern().Match(json);
        return m.Success ? m.Groups[1].Value + (m.Groups[2].Success ? "/" + m.Groups[2].Value : "")
            : json.Contains("\"nfproto\"}},\"right\":\"ipv6\"", StringComparison.Ordinal) ? "::/0"
            : null;
    }

    [GeneratedRegex("\"saddr\"\\}\\},\"right\":(?:\\{\"prefix\":\\{\"addr\":)?\"([^\"]+)\"(?:,\"len\":(\\d+))?")]
    private static partial Regex SourcePattern();

    private static string Normalize(JsonElement item)
    {
        using var buffer = new MemoryStream();
        using (var writer = new Utf8JsonWriter(buffer))
        {
            Write(writer, item);
        }

        return Encoding.UTF8.GetString(buffer.ToArray());
    }

    private static void Write(Utf8JsonWriter writer, JsonElement e)
    {
        switch (e.ValueKind)
        {
            case JsonValueKind.Object:
                writer.WriteStartObject();
                foreach (var p in e.EnumerateObject())
                {
                    if (p.NameEquals("handle") || p.NameEquals("index"))
                    {
                        continue;
                    }

                    writer.WritePropertyName(p.Name);
                    if (p.NameEquals("counter"))
                    {
                        writer.WriteNullValue();
                    }
                    else
                    {
                        Write(writer, p.Value);
                    }
                }

                writer.WriteEndObject();
                break;
            case JsonValueKind.Array:
                writer.WriteStartArray();
                foreach (var x in e.EnumerateArray())
                {
                    Write(writer, x);
                }

                writer.WriteEndArray();
                break;
            default:
                e.WriteTo(writer);
                break;
        }
    }
}
