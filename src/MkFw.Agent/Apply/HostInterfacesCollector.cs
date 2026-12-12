using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using MkFw.Contracts.Agent;
using MkFw.Contracts.Apply;

namespace MkFw.Agent.Apply;

public static class HostInterfacesCollector
{
    public static IReadOnlyList<HostInterfaceDto> Collect()
    {
        var list = new List<HostInterfaceDto>();
        foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (ni.OperationalStatus != OperationalStatus.Up)
            {
                continue;
            }

            if (ni.NetworkInterfaceType is NetworkInterfaceType.Loopback)
            {
                continue;
            }

            if (ContainerBridgeNames.IsContainerBridge(ni.Name))
            {
                continue;
            }

            foreach (var ua in ni.GetIPProperties().UnicastAddresses)
            {
                if (ua.Address.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
                {
                    continue;
                }

                if (IPAddress.IsLoopback(ua.Address))
                {
                    continue;
                }

                // link-local IPv6 и scope id (%eth0) — не «своя подсеть»
                var addrText = ua.Address.ToString();
                if (addrText.Contains('%', StringComparison.Ordinal))
                {
                    continue;
                }

                if (ua.Address.AddressFamily == AddressFamily.InterNetworkV6
                    && CidrList.IsIpv6LinkLocal(addrText))
                {
                    continue;
                }

                var prefix = ua.PrefixLength;
                if (prefix <= 0)
                {
                    prefix = ua.Address.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
                }

                list.Add(new HostInterfaceDto
                {
                    Name = ni.Name,
                    Address = ua.Address.ToString(),
                    PrefixLength = prefix,
                });
            }
        }

        return list;
    }

    /// <summary>Подсети мостов контейнеров — для фильтра статистики сети.</summary>
    public static IReadOnlyList<string> CollectContainerBridgeCidrs()
    {
        var list = new List<string>();
        foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (!ContainerBridgeNames.IsContainerBridge(ni.Name))
            {
                continue;
            }

            foreach (var ua in ni.GetIPProperties().UnicastAddresses)
            {
                if (ua.Address.AddressFamily != AddressFamily.InterNetwork)
                {
                    continue;
                }

                var prefix = ua.PrefixLength > 0 ? ua.PrefixLength : 16;
                list.Add($"{ua.Address}/{prefix}");
            }
        }

        return list;
    }
}
