using System.Globalization;
using System.Text.Json;

namespace MkFw.Contracts.Apply;

/// <summary>
/// Разбор DNAT из вывода <c>nft -j list ruleset</c> (только чтение).
/// Строит соответствие «порт хоста → адрес:порт контейнера».
/// </summary>
public static class ContainerDnatParser
{
    private static readonly JsonDocumentOptions DocOptions = new()
    {
        AllowTrailingCommas = true,
        CommentHandling = JsonCommentHandling.Skip,
    };

    public static IReadOnlyList<ContainerPortMap> Parse(string? nftJson)
    {
        if (string.IsNullOrWhiteSpace(nftJson))
        {
            return [];
        }

        try
        {
            using var doc = JsonDocument.Parse(nftJson, DocOptions);
            var maps = new List<ContainerPortMap>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            Walk(doc.RootElement, maps, seen);
            return maps
                .OrderBy(m => m.Protocol, StringComparer.OrdinalIgnoreCase)
                .ThenBy(m => m.HostPort)
                .ThenBy(m => m.ContainerAddress, StringComparer.Ordinal)
                .ThenBy(m => m.ContainerPort)
                .ToList();
        }
        catch (JsonException)
        {
            return [];
        }
    }

    /// <summary>
    /// Разбор DNAT из <c>iptables-save -t nat</c>. Docker через iptables-nft в <c>nft -j</c> даёт
    /// <c>{"xt":{"name":"DNAT"}}</c> без адреса назначения — адрес есть только здесь (лаба 13.12.2026).
    /// Пробросы только на loopback (<c>-d 127.0.0.0/8</c>) пропускаются: снаружи недоступны.
    /// </summary>
    public static IReadOnlyList<ContainerPortMap> ParseIptablesSave(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return [];
        }

        var maps = new List<ContainerPortMap>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var raw in text.Split('\n'))
        {
            var line = raw.Trim();
            if (!line.StartsWith("-A ", StringComparison.Ordinal) || !line.Contains("-j DNAT", StringComparison.Ordinal))
            {
                continue;
            }

            var t = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            string? proto = null, dest = null, to = null;
            int? dport = null;
            for (var i = 0; i < t.Length - 1; i++)
            {
                switch (t[i])
                {
                    case "-p": proto = t[i + 1].ToLowerInvariant(); break;
                    case "--dport": if (int.TryParse(t[i + 1], NumberStyles.Integer, CultureInfo.InvariantCulture, out var dp)) dport = dp; break;
                    case "-d": if (i == 0 || t[i - 1] != "!") dest = t[i + 1]; break;
                    case "--to-destination": to = t[i + 1]; break;
                }
            }

            if (dport is null or <= 0 or > 65535 || string.IsNullOrWhiteSpace(to) || proto is not ("tcp" or "udp"))
            {
                continue;
            }

            if (dest is not null && (dest.StartsWith("127.", StringComparison.Ordinal) || dest.StartsWith("::1", StringComparison.Ordinal)))
            {
                continue;
            }

            if (!TrySplitHostPort(to, out var addr, out var cport))
            {
                continue;
            }

            var containerPort = cport ?? dport.Value;
            if (!seen.Add($"{proto}:{dport}->{addr}:{containerPort}"))
            {
                continue;
            }

            maps.Add(new ContainerPortMap
            {
                Protocol = proto,
                HostPort = dport.Value,
                ContainerAddress = addr,
                ContainerPort = containerPort,
            });
        }

        return maps
            .OrderBy(m => m.Protocol, StringComparer.OrdinalIgnoreCase)
            .ThenBy(m => m.HostPort)
            .ThenBy(m => m.ContainerAddress, StringComparer.Ordinal)
            .ThenBy(m => m.ContainerPort)
            .ToList();
    }

    /// <summary>«172.19.0.4:53», «[fd00::4]:53», «172.19.0.4» (порт тот же), диапазон портов — первый.</summary>
    private static bool TrySplitHostPort(string to, out string addr, out int? port)
    {
        addr = to;
        port = null;
        string? portPart = null;
        if (to.StartsWith('['))
        {
            var close = to.IndexOf(']', StringComparison.Ordinal);
            if (close < 0) return false;
            addr = to[1..close];
            if (close + 1 < to.Length && to[close + 1] == ':') portPart = to[(close + 2)..];
        }
        else if (to.Count(c => c == ':') == 1)
        {
            var c = to.IndexOf(':', StringComparison.Ordinal);
            addr = to[..c];
            portPart = to[(c + 1)..];
        }

        if (!string.IsNullOrEmpty(portPart))
        {
            var dash = portPart.IndexOf('-', StringComparison.Ordinal);
            if (dash > 0) portPart = portPart[..dash];
            if (!int.TryParse(portPart, NumberStyles.Integer, CultureInfo.InvariantCulture, out var p) || p is <= 0 or > 65535)
            {
                return false;
            }

            port = p;
        }

        return !string.IsNullOrWhiteSpace(addr);
    }

    /// <summary>Объединить пробросы из nft и iptables-save без дублей.</summary>
    public static IReadOnlyList<ContainerPortMap> Merge(params IReadOnlyList<ContainerPortMap>[] sources) =>
        sources.SelectMany(s => s)
            .GroupBy(m => $"{m.Protocol.ToLowerInvariant()}:{m.HostPort}->{m.ContainerAddress}:{m.ContainerPort}", StringComparer.OrdinalIgnoreCase)
            .Select(g => g.First())
            .OrderBy(m => m.Protocol, StringComparer.OrdinalIgnoreCase)
            .ThenBy(m => m.HostPort)
            .ThenBy(m => m.ContainerAddress, StringComparer.Ordinal)
            .ThenBy(m => m.ContainerPort)
            .ToList();

    /// <summary>Цепочки docker/podman в nft (для проверки после --reload).</summary>
    public static bool HasContainerNatChains(string? nftTextOrJson)
    {
        if (string.IsNullOrWhiteSpace(nftTextOrJson))
        {
            return false;
        }

        return nftTextOrJson.Contains("DOCKER", StringComparison.OrdinalIgnoreCase)
               || nftTextOrJson.Contains("CNI-HOSTPORT", StringComparison.OrdinalIgnoreCase)
               || nftTextOrJson.Contains("CNI-DNAT", StringComparison.OrdinalIgnoreCase)
               || nftTextOrJson.Contains("NETAVARK", StringComparison.OrdinalIgnoreCase)
               || nftTextOrJson.Contains("PODMAN", StringComparison.OrdinalIgnoreCase);
    }

    private static void Walk(JsonElement el, List<ContainerPortMap> maps, HashSet<string> seen)
    {
        switch (el.ValueKind)
        {
            case JsonValueKind.Object:
                if (el.TryGetProperty("rule", out var rule))
                {
                    TryParseRule(rule, maps, seen);
                }

                if (el.TryGetProperty("nftables", out var arr) && arr.ValueKind == JsonValueKind.Array)
                {
                    foreach (var item in arr.EnumerateArray())
                    {
                        Walk(item, maps, seen);
                    }
                }

                foreach (var prop in el.EnumerateObject())
                {
                    if (prop.NameEquals("rule") || prop.NameEquals("nftables"))
                    {
                        continue;
                    }

                    Walk(prop.Value, maps, seen);
                }

                break;
            case JsonValueKind.Array:
                foreach (var item in el.EnumerateArray())
                {
                    Walk(item, maps, seen);
                }

                break;
        }
    }

    private static void TryParseRule(JsonElement rule, List<ContainerPortMap> maps, HashSet<string> seen)
    {
        if (!rule.TryGetProperty("expr", out var expr) || expr.ValueKind != JsonValueKind.Array)
        {
            return;
        }

        string? proto = null;
        int? hostPort = null;
        string? dnatAddr = null;
        int? dnatPort = null;

        foreach (var step in expr.EnumerateArray())
        {
            if (step.ValueKind != JsonValueKind.Object)
            {
                continue;
            }

            if (TryMatchDport(step, out var p, out var port))
            {
                proto = p;
                hostPort = port;
            }

            if (TryMatchProtocol(step, out var protoOnly))
            {
                proto ??= protoOnly;
            }

            if (TryDnat(step, out var addr, out var toPort))
            {
                dnatAddr = addr;
                dnatPort = toPort;
            }
        }

        if (hostPort is null || string.IsNullOrWhiteSpace(dnatAddr))
        {
            return;
        }

        var protocol = string.IsNullOrWhiteSpace(proto) ? "tcp" : proto.Trim().ToLowerInvariant();
        var containerPort = dnatPort ?? hostPort.Value;
        var key = $"{protocol}:{hostPort.Value}->{dnatAddr}:{containerPort}";
        if (!seen.Add(key))
        {
            return;
        }

        maps.Add(new ContainerPortMap
        {
            Protocol = protocol,
            HostPort = hostPort.Value,
            ContainerAddress = dnatAddr.Trim(),
            ContainerPort = containerPort,
        });
    }

    private static bool TryMatchDport(JsonElement step, out string? proto, out int port)
    {
        proto = null;
        port = 0;
        if (!step.TryGetProperty("match", out var match))
        {
            return false;
        }

        if (!match.TryGetProperty("op", out var op)
            || op.GetString() is not ("==" or "eq"))
        {
            // некоторые версии без op
            if (op.ValueKind is not JsonValueKind.Undefined and not JsonValueKind.Null
                && op.GetString() is not null)
            {
                return false;
            }
        }

        if (!match.TryGetProperty("left", out var left))
        {
            return false;
        }

        if (!IsDportPayload(left, out proto))
        {
            return false;
        }

        if (!match.TryGetProperty("right", out var right))
        {
            return false;
        }

        return TryGetInt(right, out port) && port is > 0 and <= 65535;
    }

    private static bool IsDportPayload(JsonElement left, out string? proto)
    {
        proto = null;
        if (left.ValueKind == JsonValueKind.Object && left.TryGetProperty("payload", out var payload))
        {
            var field = payload.TryGetProperty("field", out var f) ? f.GetString() : null;
            if (!string.Equals(field, "dport", StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            proto = payload.TryGetProperty("protocol", out var p) ? p.GetString() : null;
            return true;
        }

        // {"tcp": {"dport": null}} style keys — редко
        return false;
    }

    private static bool TryMatchProtocol(JsonElement step, out string? proto)
    {
        proto = null;
        if (!step.TryGetProperty("match", out var match))
        {
            return false;
        }

        if (!match.TryGetProperty("left", out var left) || left.ValueKind != JsonValueKind.Object)
        {
            return false;
        }

        if (left.TryGetProperty("meta", out var meta)
            && meta.TryGetProperty("key", out var key)
            && string.Equals(key.GetString(), "l4proto", StringComparison.OrdinalIgnoreCase)
            && match.TryGetProperty("right", out var right))
        {
            proto = right.ValueKind == JsonValueKind.String ? right.GetString() : null;
            if (right.ValueKind == JsonValueKind.Number && right.TryGetInt32(out var n))
            {
                proto = n switch { 6 => "tcp", 17 => "udp", _ => null };
            }

            return !string.IsNullOrWhiteSpace(proto);
        }

        return false;
    }

    private static bool TryDnat(JsonElement step, out string addr, out int? port)
    {
        addr = string.Empty;
        port = null;
        if (!step.TryGetProperty("dnat", out var dnat) || dnat.ValueKind != JsonValueKind.Object)
        {
            return false;
        }

        if (dnat.TryGetProperty("addr", out var a))
        {
            addr = a.ValueKind == JsonValueKind.String
                ? a.GetString() ?? string.Empty
                : a.ToString();
        }

        if (string.IsNullOrWhiteSpace(addr) && dnat.TryGetProperty("ip", out var ip))
        {
            // иногда {"dnat":{"ip":{"addr":"...","port":N}}}
            if (ip.ValueKind == JsonValueKind.Object)
            {
                if (ip.TryGetProperty("addr", out var ia))
                {
                    addr = ia.GetString() ?? string.Empty;
                }

                if (ip.TryGetProperty("port", out var ipPort) && TryGetInt(ipPort, out var pp))
                {
                    port = pp;
                }
            }
        }

        if (dnat.TryGetProperty("port", out var p) && TryGetInt(p, out var dp))
        {
            port = dp;
        }

        return !string.IsNullOrWhiteSpace(addr);
    }

    private static bool TryGetInt(JsonElement el, out int value)
    {
        value = 0;
        switch (el.ValueKind)
        {
            case JsonValueKind.Number:
                return el.TryGetInt32(out value);
            case JsonValueKind.String:
                return int.TryParse(el.GetString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out value);
            case JsonValueKind.Object:
                // {"set": [80]} или {"range":[...]}
                if (el.TryGetProperty("set", out var set) && set.ValueKind == JsonValueKind.Array
                    && set.GetArrayLength() > 0)
                {
                    return TryGetInt(set[0], out value);
                }

                break;
        }

        return false;
    }
}
