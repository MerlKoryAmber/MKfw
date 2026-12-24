using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using MkFw.Contracts.Apply;

namespace MkFw.Agent.Apply;

/// <summary>Один фильтр WFP. Место в списке — порядок: срабатывает первый подошедший.</summary>
public sealed class WfpFilterSpec
{
    public string Name { get; set; } = "";

    public bool Allow { get; set; }

    public bool V6 { get; set; }

    /// <summary>Номер протокола IP; null — любой.</summary>
    public int? Protocol { get; set; }

    /// <summary>Локальный порт, у ICMP — тип сообщения; null — любой.</summary>
    public int? PortFrom { get; set; }

    public int? PortTo { get; set; }

    public int? RemotePort { get; set; }

    /// <summary>IP или подсеть с другой стороны; null — любой.</summary>
    public string? Remote { get; set; }

    /// <summary>Только соединения хоста с самим собой.</summary>
    public bool Loopback { get; set; }

    /// <summary>Ключ фильтра: место + содержимое. Есть ключ в системе — фильтр стоит в точности такой.</summary>
    public Guid Key(int index) =>
        new(SHA256.HashData(Encoding.UTF8.GetBytes(
            index.ToString(CultureInfo.InvariantCulture) + "|" + AgentJson.SerializeApi(this))).AsSpan(0, 16));
}

/// <summary>Набор панели → фильтры WFP в том же порядке, без раскладки на диапазоны.</summary>
public static class WfpRuleSet
{
    /// <summary>Группа, под которой свои правила видны в снимке (и лежали в файрволе Windows до 0.16.0).</summary>
    public const string GroupName = "MKFW";

    public const int Icmp = 1;
    public const int Igmp = 2;
    public const int Tcp = 6;
    public const int Udp = 17;
    public const int IcmpV6 = 58;

    /// <summary>
    /// Порядок: сервер управления → служебное → остальное по списку.
    /// Служебное — то, без чего запрет входящих отрезал бы хосту сеть: сам себе, DHCP, ошибки ICMP, соседи IPv6.
    /// </summary>
    public static List<WfpFilterSpec> Build(IReadOnlyList<CompiledFirewallRule> rules)
    {
        ArgumentNullException.ThrowIfNull(rules);
        var ordered = rules.OrderBy(r => r.Priority).ToList();
        if (ordered.Count == 0 || ordered[0].Kind != "server" || !IsAllow(ordered[0]))
        {
            throw new InvalidOperationException("Набор без доступа к серверу управления — применение отклонено.");
        }

        var list = ordered.Where(r => r.Kind == "server").Select(Map).ToList();
        list.AddRange(Base());
        list.AddRange(ordered.Where(r => r.Kind != "server").Select(Map));
        for (var i = 0; i < list.Count; i++)
        {
            list[i].Name = string.Create(CultureInfo.InvariantCulture, $"MKFW {i + 1:000} {list[i].Name}");
        }

        return list;
    }

    private static IEnumerable<WfpFilterSpec> Base()
    {
        yield return new WfpFilterSpec { Name = "Сам хост", Allow = true, Loopback = true };
        yield return new WfpFilterSpec { Name = "Сам хост", Allow = true, V6 = true, Loopback = true };
        yield return Service("DHCP", false, Udp, 68, 68, 67);
        yield return Service("DHCPv6", true, Udp, 546, 546, 547);
        yield return Service("ICMP: адресат недоступен", false, Icmp, 3, 3);
        yield return new WfpFilterSpec { Name = "IGMP", Allow = true, Protocol = Igmp };
        yield return Service("ICMPv6: ошибки доставки", true, IcmpV6, 1, 4);
        yield return Service("ICMPv6: соседи и маршрутизаторы", true, IcmpV6, 130, 136);
    }

    private static WfpFilterSpec Service(string name, bool v6, int proto, int from, int to, int? remotePort = null) =>
        new()
        {
            Name = name, Allow = true, V6 = v6, Protocol = proto, PortFrom = from, PortTo = to, RemotePort = remotePort,
        };

    private static WfpFilterSpec Map(CompiledFirewallRule r)
    {
        if (!string.Equals(r.Direction, nameof(RuleDirection.In), StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException("Исходящие правила на Windows пока не применяются.");
        }

        var v6 = string.Equals(r.Family, "ipv6", StringComparison.OrdinalIgnoreCase);
        int? proto = r.Protocol.ToUpperInvariant() switch
        {
            "TCP" => Tcp,
            "UDP" => Udp,
            "ICMP" => v6 ? IcmpV6 : Icmp,
            "ANY" => null,
            _ => throw new InvalidOperationException("Неизвестный протокол правила: " + r.Protocol),
        };
        var spec = new WfpFilterSpec
        {
            Name = r.Kind switch
            {
                "server" => "Сервер управления",
                "management" => "Адреса управления",
                "inbound-default" => "Входящие по умолчанию",
                _ => string.IsNullOrWhiteSpace(r.Comment) ? "Правило" : r.Comment.Trim(),
            },
            Allow = IsAllow(r),
            V6 = v6,
            Protocol = proto,
            Remote = string.IsNullOrWhiteSpace(r.RemoteAddress) ? null : r.RemoteAddress.Trim(),
        };
        if (!string.IsNullOrWhiteSpace(r.Port))
        {
            if (proto is not (Tcp or Udp))
            {
                throw new InvalidOperationException("Порт указан у правила без TCP/UDP.");
            }

            var p = r.Port.Split('-');
            spec.PortFrom = ParsePort(p[0]);
            spec.PortTo = ParsePort(p[^1]);
        }

        return spec;
    }

    private static int ParsePort(string raw) =>
        int.TryParse(raw.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var p) && p is >= 1 and <= 65535
            ? p
            : throw new InvalidOperationException("Некорректный порт правила: " + raw);

    private static bool IsAllow(CompiledFirewallRule r) => r.Action.ToUpperInvariant() switch
    {
        "ALLOW" => true,
        "DENY" => false,
        _ => throw new InvalidOperationException("Неизвестное действие правила: " + r.Action),
    };
}