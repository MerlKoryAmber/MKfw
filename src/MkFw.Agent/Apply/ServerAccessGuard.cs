using System.Globalization;
using System.Net;
using MkFw.Contracts.Apply;

namespace MkFw.Agent.Apply;

/// <summary>
/// Вшитая защита доступа к серверу управления (план §2 п. 0).
/// Accept с адресов сервера — первым правилом input (priority server).
/// Набор без этих accept не применяется.
/// </summary>
public static class ServerAccessGuard
{
    /// <summary>Сервер переехал, а стоявший набор разрешает прежний адрес.</summary>
    public const string StaleSetError =
        "В наборе нет доступа к текущему адресу сервера управления — он не возвращён. Нажмите «Применить» в панели.";

    public sealed record ServerEndpoint(IReadOnlyList<IPAddress> Addresses, int Port, bool ServerIsHostname);

    public sealed record GuardResult(
        bool Ok,
        string? ErrorRu,
        IReadOnlyList<CompiledFirewallRule> AugmentedRules);

    public static ServerEndpoint ResolveServer(
        string serverUrl,
        string dataDir,
        Func<string, IReadOnlyList<IPAddress>>? dnsLookup = null)
    {
        dnsLookup ??= static host =>
        {
            try { return Dns.GetHostAddresses(host); }
            catch { return []; }
        };

        if (!Uri.TryCreate(serverUrl, UriKind.Absolute, out var uri))
        {
            throw new InvalidOperationException("Некорректный ServerUrl агента.");
        }

        var port = uri.Port > 0 ? uri.Port : ApplyConstants.DefaultAgentPort;
        var host = uri.IdnHost;
        var isIp = IPAddress.TryParse(host, out var singleIp);
        var isHostname = !isIp;

        var addresses = new List<IPAddress>();
        if (isIp && singleIp is not null)
        {
            addresses.Add(singleIp);
        }
        else
        {
            addresses.AddRange(dnsLookup(host));
        }

        var cachePath = Path.Combine(dataDir, "server-ips.cache");
        if (addresses.Count > 0)
        {
            try
            {
                File.WriteAllLines(cachePath, addresses.Select(a => a.ToString()));
            }
            catch { /* */ }
        }
        else if (File.Exists(cachePath))
        {
            foreach (var line in File.ReadAllLines(cachePath))
            {
                if (IPAddress.TryParse(line.Trim(), out var cached))
                {
                    addresses.Add(cached);
                }
            }
        }

        return new ServerEndpoint(addresses.Distinct().ToList(), port, isHostname);
    }

    /// <summary>
    /// Добавляет accept с каждого IP сервера (kind=server) и проверяет наличие.
    /// Исходящие — отказ.
    /// </summary>
    public static GuardResult EnsureServerAccess(
        IReadOnlyList<CompiledFirewallRule> desired,
        ServerEndpoint server)
    {
        ArgumentNullException.ThrowIfNull(desired);
        ArgumentNullException.ThrowIfNull(server);

        if (server.Addresses.Count == 0)
        {
            return new GuardResult(false, "Не удалось определить IP сервера управления — применение отклонено.", desired);
        }

        foreach (var rule in desired)
        {
            if (string.Equals(rule.Direction, nameof(RuleDirection.Out), StringComparison.OrdinalIgnoreCase)
                || rule.UseEgressPolicy)
            {
                return new GuardResult(
                    false,
                    "Набор содержит исходящие правила — в этом этапе применение отклонено.",
                    desired);
            }
        }

        var augmented = desired
            .Where(r => !string.Equals(r.Kind, "server", StringComparison.OrdinalIgnoreCase))
            .ToList();

        foreach (var ip in server.Addresses.OrderBy(a => a.AddressFamily).ThenBy(a => a.ToString()))
        {
            var family = ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6
                ? "ipv6"
                : "ipv4";
            augmented.Add(new CompiledFirewallRule
            {
                Kind = "server",
                Priority = ApplyConstants.PriorityServer,
                Direction = nameof(RuleDirection.In),
                Action = nameof(RuleAction.Allow),
                Protocol = nameof(RuleProtocol.Any),
                RemoteAddress = ip.ToString(),
                Comment = "Сервер управления",
                Family = family,
            });
        }

        var ordered = augmented
            .OrderBy(r => r.Priority)
            .ThenBy(r => r.Kind, StringComparer.Ordinal)
            .ThenBy(r => r.Family, StringComparer.Ordinal)
            .ThenBy(r => r.RemoteAddress ?? "", StringComparer.Ordinal)
            .ToList();

        if (!ordered.Any(r =>
                string.Equals(r.Kind, "server", StringComparison.OrdinalIgnoreCase)
                && string.Equals(r.Action, nameof(RuleAction.Allow), StringComparison.OrdinalIgnoreCase)))
        {
            return new GuardResult(
                false,
                "Набор без accept сервера управления — применение отклонено.",
                desired);
        }

        // явный deny сервера с приоритетом ≤ server — отказ
        foreach (var ip in server.Addresses)
        {
            var ipStr = ip.ToString();
            foreach (var r in ordered)
            {
                if (r.Priority > ApplyConstants.PriorityServer)
                {
                    continue;
                }

                if (!string.Equals(r.Action, nameof(RuleAction.Deny), StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                if (string.IsNullOrWhiteSpace(r.RemoteAddress))
                {
                    // deny «отовсюду» с priority ≤ server — режет сервер
                    if (r.Priority < ApplyConstants.PriorityServer
                        || (r.Priority == ApplyConstants.PriorityServer
                            && !string.Equals(r.Kind, "server", StringComparison.Ordinal)))
                    {
                        return new GuardResult(
                            false,
                            string.Create(CultureInfo.InvariantCulture,
                                $"Набор блокирует сервер управления ({ipStr}) — применение отклонено."),
                            desired);
                    }
                }
                else if (string.Equals(r.RemoteAddress, ipStr, StringComparison.OrdinalIgnoreCase)
                         || Covers(r.RemoteAddress, ip))
                {
                    return new GuardResult(
                        false,
                        string.Create(CultureInfo.InvariantCulture,
                            $"Набор блокирует сервер управления ({ipStr}) — применение отклонено."),
                        desired);
                }
            }
        }

        return new GuardResult(true, null, ordered);
    }

    private static bool Covers(string? cidr, IPAddress ip)
    {
        if (string.IsNullOrWhiteSpace(cidr) || !cidr.Contains('/', StringComparison.Ordinal))
        {
            return false;
        }

        try
        {
            var parts = cidr.Split('/');
            if (!IPAddress.TryParse(parts[0], out var network) || !int.TryParse(parts[1], out var prefix))
            {
                return false;
            }

            if (network.AddressFamily != ip.AddressFamily)
            {
                return false;
            }

            var netBytes = network.GetAddressBytes();
            var ipBytes = ip.GetAddressBytes();
            var fullBytes = prefix / 8;
            var remBits = prefix % 8;
            for (var i = 0; i < fullBytes; i++)
            {
                if (netBytes[i] != ipBytes[i]) return false;
            }

            if (remBits == 0) return true;
            var mask = (byte)(0xFF << (8 - remBits));
            return (netBytes[fullBytes] & mask) == (ipBytes[fullBytes] & mask);
        }
        catch
        {
            return false;
        }
    }
}
