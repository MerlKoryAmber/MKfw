using MkFw.Contracts.Apply;
using MkFw.Server.Data.Entities;

namespace MkFw.Server.Agents.Apply;

/// <summary>Разбор/сборка Value для NetObject и валидация.</summary>
public static class NetObjectValue
{
    public static void ValidateOrThrow(NetObjectKind kind, string value)
    {
        if (kind == NetObjectKind.Addresses)
        {
            if (string.IsNullOrWhiteSpace(value))
            {
                throw new ArgumentOutOfRangeException(null, "Укажите хотя бы один адрес или подсеть.");
            }

            if (!CidrList.TryParse(value, out _, out var err))
            {
                throw new ArgumentOutOfRangeException(null, err);
            }

            return;
        }

        if (!TryParseService(value, out _, out _, out var serr))
        {
            throw new ArgumentOutOfRangeException(null, serr);
        }
    }

    public static string FormatService(HostRuleProtocol protocol, string ports)
    {
        var p = protocol switch
        {
            HostRuleProtocol.Udp => "udp",
            HostRuleProtocol.Icmp => "icmp",
            HostRuleProtocol.Any => "any",
            _ => "tcp",
        };
        return $"{p}:{ports?.Trim() ?? ""}";
    }

    public static bool TryParseService(
        string? raw,
        out HostRuleProtocol protocol,
        out string ports,
        out string? errorRu)
    {
        protocol = HostRuleProtocol.Tcp;
        ports = "";
        errorRu = null;
        if (string.IsNullOrWhiteSpace(raw))
        {
            errorRu = "Значение сервиса пусто.";
            return false;
        }

        var idx = raw.IndexOf(':');
        if (idx <= 0)
        {
            errorRu = "Сервис: формат «протокол:порты», например tcp:80,443.";
            return false;
        }

        var protoRaw = raw[..idx].Trim().ToLowerInvariant();
        ports = raw[(idx + 1)..].Trim();
        protocol = protoRaw switch
        {
            "tcp" => HostRuleProtocol.Tcp,
            "udp" => HostRuleProtocol.Udp,
            "icmp" => HostRuleProtocol.Icmp,
            "any" => HostRuleProtocol.Any,
            _ => HostRuleProtocol.Tcp,
        };
        if (protoRaw is not ("tcp" or "udp" or "icmp" or "any"))
        {
            errorRu = "Протокол сервиса: tcp, udp, icmp или any.";
            return false;
        }

        if (protocol is HostRuleProtocol.Tcp or HostRuleProtocol.Udp)
        {
            if (string.IsNullOrWhiteSpace(ports))
            {
                errorRu = "Для TCP/UDP укажите порты.";
                return false;
            }

            if (!PortList.TryParse(ports, out _, out var perr))
            {
                errorRu = perr;
                return false;
            }
        }

        return true;
    }
}
