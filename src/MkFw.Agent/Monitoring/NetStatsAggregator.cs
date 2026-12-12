using System.Net;
using MkFw.Contracts.Agent;

namespace MkFw.Agent.Monitoring;

/// <summary>
/// Ключ: исходящая — (Out, протокол, удалённый адрес, удалённый порт, процесс);
/// входящая — (In, протокол, локальный порт, удалённый адрес, процесс).
/// В ключевых полях — 0 / "" вместо null.
/// </summary>
public readonly record struct ConnectionKey(
    string Direction,
    string Protocol,
    int LocalPort,
    string RemoteAddress,
    int RemotePort,
    string Process) : IEquatable<ConnectionKey>
{
    public bool Equals(ConnectionKey other) =>
        Direction == other.Direction
        && Protocol == other.Protocol
        && LocalPort == other.LocalPort
        && string.Equals(RemoteAddress, other.RemoteAddress, StringComparison.Ordinal)
        && RemotePort == other.RemotePort
        && string.Equals(Process, other.Process, StringComparison.Ordinal);

    public override int GetHashCode() =>
        HashCode.Combine(Direction, Protocol, LocalPort, RemoteAddress, RemotePort, Process);
}

public sealed class NetStatsAggregator
{
    public const int MaxKeys = 20_000;

    private readonly object _gate = new();
    private readonly Dictionary<ConnectionKey, Agg> _map = new();
    private long _dropped;
    private IPAddress[] _serverAddresses = [];
    private int _serverPort;
    private DateTimeOffset _dnsCachedAt = DateTimeOffset.MinValue;
    private string? _dnsHost;
    private TimeSpan _dnsTtl = TimeSpan.FromMinutes(5);
    private HashSet<string> _localAddressKeys = new(StringComparer.OrdinalIgnoreCase);
    private List<(System.Net.IPAddress Network, int Prefix)> _bridgeCidrs = [];

    private sealed class Agg
    {
        public long Count;
        public DateTimeOffset First;
        public DateTimeOffset Last;
    }

    /// <summary>Адреса хоста: трафик к ним (self) и loopback не учитываются.</summary>
    public void ConfigureLocalAddresses(IEnumerable<IPAddress> addresses)
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var a in addresses)
        {
            set.Add(a.ToString());
        }

        lock (_gate)
        {
            _localAddressKeys = set;
        }
    }

    /// <summary>Подсети мостов контейнеров — связи с ними не записываем.</summary>
    public void ConfigureContainerBridgeCidrs(IEnumerable<string> cidrs)
    {
        var list = new List<(IPAddress, int)>();
        foreach (var c in cidrs)
        {
            var slash = c.IndexOf('/');
            if (slash <= 0) continue;
            if (!IPAddress.TryParse(c[..slash], out var net)) continue;
            if (!int.TryParse(c[(slash + 1)..], out var prefix)) continue;
            list.Add((net, prefix));
        }

        lock (_gate)
        {
            _bridgeCidrs = list;
        }
    }

    public void ConfigureServerEndpoint(string? serverHost, int serverPort, TimeSpan? dnsTtl = null)
    {
        _serverPort = serverPort;
        if (dnsTtl is TimeSpan t)
        {
            _dnsTtl = t;
        }

        if (string.IsNullOrWhiteSpace(serverHost))
        {
            _serverAddresses = [];
            _dnsHost = null;
            return;
        }

        if (IPAddress.TryParse(serverHost, out var ip))
        {
            _serverAddresses = [ip];
            _dnsHost = null;
            return;
        }

        // кэш DNS: обновить, если хост сменился или TTL истёк
        if (!string.Equals(_dnsHost, serverHost, StringComparison.OrdinalIgnoreCase)
            || DateTimeOffset.UtcNow - _dnsCachedAt > _dnsTtl
            || _serverAddresses.Length == 0)
        {
            try
            {
                _serverAddresses = Dns.GetHostAddresses(serverHost);
                _dnsHost = serverHost;
                _dnsCachedAt = DateTimeOffset.UtcNow;
            }
            catch
            {
                // оставляем прежний кэш, если был
                if (_serverAddresses.Length == 0)
                {
                    _dnsHost = serverHost;
                }
            }
        }
    }

    public void Observe(
        string direction,
        string protocol,
        int? localPort,
        string? remoteAddress,
        int? remotePort,
        string? process,
        DateTimeOffset? at = null)
    {
        var when = at ?? DateTimeOffset.UtcNow;
        if (IsLoopbackOrSelf(remoteAddress))
        {
            return;
        }

        if (IsContainerBridgeAddress(remoteAddress))
        {
            return;
        }

        if (IsServerTraffic(direction, remoteAddress, remotePort, localPort))
        {
            return;
        }

        var dir = string.Equals(direction, "Inbound", StringComparison.OrdinalIgnoreCase)
                  || string.Equals(direction, "In", StringComparison.OrdinalIgnoreCase)
            ? "Inbound"
            : "Outbound";
        var proto = (protocol ?? "Other").Trim().ToUpperInvariant();
        var proc = string.IsNullOrWhiteSpace(process) ? "неизвестно" : process.Trim();
        if (proc.Length > 512)
        {
            proc = proc[..512];
        }

        var remote = remoteAddress?.Trim() ?? "";
        // исходящая: без локального порта; входящая: без удалённого порта
        int storedLocal;
        int storedRemotePort;
        if (dir == "Inbound")
        {
            storedLocal = localPort ?? 0;
            storedRemotePort = 0;
        }
        else
        {
            storedLocal = 0;
            storedRemotePort = remotePort ?? 0;
        }

        var key = new ConnectionKey(dir, proto, storedLocal, remote, storedRemotePort, proc);
        lock (_gate)
        {
            if (_map.TryGetValue(key, out var agg))
            {
                agg.Count++;
                if (when < agg.First) agg.First = when;
                if (when > agg.Last) agg.Last = when;
                return;
            }

            if (_map.Count >= MaxKeys)
            {
                _dropped++;
                return;
            }

            _map[key] = new Agg { Count = 1, First = when, Last = when };
        }
    }

    public (IReadOnlyList<NetConnectionDto> Items, long Dropped) SnapshotAndClear(int maxItems)
    {
        lock (_gate)
        {
            var dropped = _dropped;
            _dropped = 0;
            if (_map.Count == 0)
            {
                return ([], dropped);
            }

            var take = Math.Min(maxItems, _map.Count);
            var selected = _map.OrderByDescending(kv => kv.Value.Last).Take(take).ToList();
            foreach (var kv in selected)
            {
                _map.Remove(kv.Key);
            }

            var items = selected.Select(kv => new NetConnectionDto
            {
                Direction = kv.Key.Direction,
                Protocol = kv.Key.Protocol,
                LocalPort = kv.Key.LocalPort == 0 && kv.Key.Direction == "Outbound" ? 0 : kv.Key.LocalPort,
                RemoteAddress = kv.Key.RemoteAddress,
                RemotePort = kv.Key.RemotePort,
                Process = kv.Key.Process,
                ConnCount = kv.Value.Count,
                FirstSeenUtc = kv.Value.First,
                LastSeenUtc = kv.Value.Last,
            }).ToList();

            return (items, dropped);
        }
    }

    public void Clear()
    {
        lock (_gate)
        {
            _map.Clear();
            _dropped = 0;
        }
    }

    public int KeyCount
    {
        get { lock (_gate) return _map.Count; }
    }

    private bool IsLoopbackOrSelf(string? remoteAddress)
    {
        if (string.IsNullOrWhiteSpace(remoteAddress))
        {
            return false;
        }

        if (IPAddress.TryParse(remoteAddress, out var ip) && IPAddress.IsLoopback(ip))
        {
            return true;
        }

        lock (_gate)
        {
            return _localAddressKeys.Contains(remoteAddress);
        }
    }

    private bool IsContainerBridgeAddress(string? remoteAddress)
    {
        if (string.IsNullOrWhiteSpace(remoteAddress) || !IPAddress.TryParse(remoteAddress, out var ip))
        {
            return false;
        }

        lock (_gate)
        {
            foreach (var (network, prefix) in _bridgeCidrs)
            {
                if (network.AddressFamily != ip.AddressFamily)
                {
                    continue;
                }

                if (MkFw.Contracts.Apply.CidrList.ContainsIp($"{network}/{prefix}", ip))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private bool IsServerTraffic(string direction, string? remoteAddress, int? remotePort, int? localPort)
    {
        if (_serverPort <= 0 || _serverAddresses.Length == 0 || remoteAddress is null)
        {
            return false;
        }

        var isInbound = string.Equals(direction, "Inbound", StringComparison.OrdinalIgnoreCase)
                        || string.Equals(direction, "In", StringComparison.OrdinalIgnoreCase);

        var matchesAddr = _serverAddresses.Any(a =>
            string.Equals(a.ToString(), remoteAddress, StringComparison.OrdinalIgnoreCase));

        if (!matchesAddr)
        {
            return false;
        }

        // исходящий к серверу: remotePort = порт агентов
        if (!isInbound && remotePort == _serverPort)
        {
            return true;
        }

        // входящий от сервера (ответ): локальный порт агента = порт канала ИЛИ удалённый порт сервера
        if (isInbound && (localPort == _serverPort || remotePort == _serverPort))
        {
            return true;
        }

        return false;
    }
}
