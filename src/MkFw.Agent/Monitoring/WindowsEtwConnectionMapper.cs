using System.Net;

namespace MkFw.Agent.Monitoring;

/// <summary>
/// Разбор полей ETW Kernel TcpIp/UdpIp.
/// В событиях Connect и Accept (IPv4/IPv6) одинаково: saddr/sport — локальная сторона, daddr/dport — удалённая.
/// </summary>
public static class WindowsEtwConnectionMapper
{
    public static (string Direction, int LocalPort, string RemoteAddress, int RemotePort) MapTcp(
        bool inbound,
        int sport,
        IPAddress saddr,
        int dport,
        IPAddress daddr) =>
        (inbound ? "Inbound" : "Outbound", sport, FormatIp(daddr), dport);

    public static (string Direction, int LocalPort, string RemoteAddress, int RemotePort) MapUdp(
        bool inboundHint,
        int sport,
        IPAddress saddr,
        int dport,
        IPAddress daddr) =>
        (inboundHint ? "Inbound" : "Outbound", sport, FormatIp(daddr), dport);

    public static string FormatIp(IPAddress addr) => addr.ToString();
}
