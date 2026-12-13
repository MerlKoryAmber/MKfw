using MkFw.Contracts.Apply;
using MkFw.Server.Agents.Apply;

namespace MkFw.Server.Components.Pages;

/// <summary>Черновики входящих правил из выбранных портов карты (состав — из графа сервера).</summary>
public static class MapDraftFactory
{
    /// <summary>
    /// Источники — все адреса порта через запятую. Для свёрнутой группы — по черновику на
    /// каждый хост-получатель (для политики группы диалог схлопнёт одинаковые).
    /// </summary>
    public static (List<HostRuleDraft> Drafts, List<Guid?> HostIds) Build(IEnumerable<MapEdgePortDto> ports)
    {
        var drafts = new List<HostRuleDraft>();
        var hostIds = new List<Guid?>();
        foreach (var p in ports.Where(x => !x.IsOutbound))
        {
            var remote = p.RemoteAddresses.Count > 0 ? string.Join(", ", p.RemoteAddresses) : p.RemoteDisplay;
            var recipients = p.RecipientHostIds is { Count: > 0 }
                ? p.RecipientHostIds.ToList()
                : p.RecipientHostId is Guid one ? [one] : new List<Guid>();
            foreach (var rid in recipients.DefaultIfEmpty(Guid.Empty))
            {
                drafts.Add(new HostRuleDraft
                {
                    Direction = RuleDirection.In,
                    Action = RuleAction.Allow,
                    Protocol = p.Protocol.ToLowerInvariant() switch
                    {
                        "udp" => RuleProtocol.Udp,
                        "icmp" => RuleProtocol.Icmp,
                        "any" => RuleProtocol.Any,
                        _ => RuleProtocol.Tcp,
                    },
                    Ports = p.Port.ToString(),
                    RemoteAddresses = remote,
                    Comment = $"с карты: {p.Protocol.ToUpperInvariant()} {p.Port}",
                    Enabled = true,
                });
                hostIds.Add(rid == Guid.Empty ? null : rid);
            }
        }

        return (drafts, hostIds);
    }
}
