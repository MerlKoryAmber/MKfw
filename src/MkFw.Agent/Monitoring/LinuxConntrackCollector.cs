using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace MkFw.Agent.Monitoring;

/// <summary>События conntrack через netlink. Модуль не загружает. Только NEW.</summary>
[SupportedOSPlatform("linux")]
public sealed class LinuxConntrackCollector : IDisposable
{
    private const int AfNetlink = 16;
    private const int NetlinkNetfilter = 12;
    private const int SolSocket = 1;
    private const int SoRcvTimeo = 20;
    private const int NlmsgError = 2;
    private const int NlmsgDone = 3;
    private const int NlmsgOverrun = 6;
    private const uint CtNew = 1;

    private static readonly TimeSpan InodeCacheTtl = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan TargetedPidMinInterval = TimeSpan.FromSeconds(1);

    private readonly NetStatsAggregator _agg;
    private readonly ILogger _logger;
    private readonly HashSet<IPAddress> _localAddresses;
    private CancellationTokenSource? _cts;
    private Task? _loop;
    private int _fd = -1;
    private Dictionary<ulong, int> _inodeCache = new();
    private DateTimeOffset _inodeCacheAt = DateTimeOffset.MinValue;
    private DateTimeOffset _targetedPidAt = DateTimeOffset.MinValue;
    private long _lostMessages;

    public string? UnavailableReason { get; private set; }
    public long LostMessages => Interlocked.Read(ref _lostMessages);

    /// <summary>Процесс, слушающий (протокол, порт) — для входящих: стабильный ключ (sshd, а не sshd-session/«неизвестно»).</summary>
    private readonly Func<string, int, string?>? _listenerProcess;

    public LinuxConntrackCollector(NetStatsAggregator agg, ILogger logger, Func<string, int, string?>? listenerProcess = null)
        : this(agg, logger)
    {
        _listenerProcess = listenerProcess;
    }

    public LinuxConntrackCollector(NetStatsAggregator agg, ILogger logger)
    {
        _agg = agg;
        _logger = logger;
        _localAddresses = NetworkInterface.GetAllNetworkInterfaces()
            .SelectMany(ni => ni.GetIPProperties().UnicastAddresses)
            .Select(u => u.Address)
            .ToHashSet();
        _agg.ConfigureLocalAddresses(_localAddresses);
    }

    public bool TryStart()
    {
        try
        {
            if (!Directory.Exists("/sys/module/nf_conntrack_netlink"))
            {
                UnavailableReason = "недоступно: модуль nf_conntrack_netlink не загружен";
                return false;
            }

            _fd = socket(AfNetlink, (int)SocketType.Raw, NetlinkNetfilter);
            if (_fd < 0)
            {
                UnavailableReason = "нет доступа к netlink (socket)";
                return false;
            }

            // SO_RCVTIMEO — чтобы Stop() будил recv
            var tv = new Timeval { tv_sec = 1, tv_usec = 0 };
            _ = setsockopt(_fd, SolSocket, SoRcvTimeo, ref tv, Marshal.SizeOf<Timeval>());

            var addr = new SockaddrNl
            {
                nl_family = AfNetlink,
                nl_pid = 0,
                nl_groups = CtNew, // только NEW — без DESTROY (двойной счёт)
            };
            if (bind(_fd, ref addr, Marshal.SizeOf<SockaddrNl>()) < 0)
            {
                UnavailableReason = "bind netlink не удался (нет CAP_NET_ADMIN?)";
                CloseFd();
                return false;
            }

            _cts = new CancellationTokenSource();
            _loop = Task.Run(() => ReadLoop(_cts.Token));
            UnavailableReason = null;
            return true;
        }
        catch (Exception ex)
        {
            UnavailableReason = "conntrack недоступен: " + ex.Message;
            _logger.LogInformation(ex, "Conntrack netlink недоступен");
            CloseFd();
            return false;
        }
    }

    public void Stop()
    {
        try { _cts?.Cancel(); } catch { /* */ }
        CloseFd();
        try { _loop?.Wait(TimeSpan.FromSeconds(2)); } catch { /* */ }
        _cts?.Dispose();
        _cts = null;
        _loop = null;
    }

    public void Dispose() => Stop();

    private void ReadLoop(CancellationToken ct)
    {
        var buf = new byte[65536];
        while (!ct.IsCancellationRequested)
        {
            int n;
            try
            {
                n = recv(_fd, buf, buf.Length, 0);
            }
            catch
            {
                break;
            }

            if (n < 0)
            {
                var err = Marshal.GetLastPInvokeError();
                // EAGAIN/EWOULDBLOCK / EINTR от таймаута — продолжаем
                if (ct.IsCancellationRequested) break;
                if (err is 11 or 4) continue; // EAGAIN, EINTR
                if (err == 105) // ENOBUFS
                {
                    Interlocked.Increment(ref _lostMessages);
                    _logger.LogWarning("conntrack: ENOBUFS, потеряно сообщений (счётчик {N})", LostMessages);
                    continue;
                }

                break;
            }

            if (n == 0)
            {
                if (ct.IsCancellationRequested) break;
                continue;
            }

            var span = buf.AsSpan(0, n);
            var offset = 0;
            while (offset + 16 <= span.Length)
            {
                var len = BitConverter.ToUInt32(span[offset..]);
                if (len < 16 || offset + (int)len > span.Length)
                {
                    break;
                }

                var nlType = BitConverter.ToUInt16(span[(offset + 4)..]);
                if (nlType is NlmsgError or NlmsgDone)
                {
                    offset += (int)((len + 3) & ~3u);
                    continue;
                }

                if (nlType == NlmsgOverrun)
                {
                    Interlocked.Increment(ref _lostMessages);
                    offset += (int)((len + 3) & ~3u);
                    continue;
                }

                var msg = span.Slice(offset, (int)len);
                if (ConntrackNetlinkParser.TryParseMessage(msg, out var evt) && evt is not null && !evt.IsDestroy)
                {
                    Handle(evt);
                }

                offset += (int)((len + 3) & ~3u);
            }
        }
    }

    private void Handle(ConntrackNetlinkParser.ConntrackEvent evt)
    {
        if (IsLoopbackOrSelf(evt.Src, evt.Dst))
        {
            return;
        }

        var dstIsLocal = _localAddresses.Contains(evt.Dst);
        var srcIsLocal = _localAddresses.Contains(evt.Src);
        string direction;
        int? localPort;
        string? remoteAddress;
        int? remotePort;
        if (dstIsLocal && !srcIsLocal)
        {
            direction = "Inbound";
            localPort = evt.DstPort;
            remoteAddress = evt.Src.ToString();
            remotePort = evt.SrcPort;
        }
        else
        {
            direction = "Outbound";
            localPort = evt.SrcPort;
            remoteAddress = evt.Dst.ToString();
            remotePort = evt.DstPort;
        }

        // входящая — процесс, слушающий локальный порт (стабильный ключ: sshd, а не sshd-session/«неизвестно»)
        var process = direction == "Inbound" && localPort is int lp
                      && _listenerProcess?.Invoke(evt.Protocol, lp) is { Length: > 0 } listener
            ? listener
            : ResolveProcess(evt.Protocol, evt.Src, evt.SrcPort, evt.Dst, evt.DstPort);
        _agg.Observe(direction, evt.Protocol, localPort, remoteAddress, remotePort, process);
    }

    private bool IsLoopbackOrSelf(IPAddress src, IPAddress dst)
    {
        if (IPAddress.IsLoopback(src) || IPAddress.IsLoopback(dst))
        {
            return true;
        }

        return _localAddresses.Contains(src) && _localAddresses.Contains(dst);
    }

    private string ResolveProcess(
        string protocol,
        IPAddress src,
        int srcPort,
        IPAddress dst,
        int dstPort)
    {
        try
        {
            if (!TryFindInodeByTuple(protocol, src, srcPort, dst, dstPort, out var inode))
            {
                return "неизвестно";
            }

            var pid = FindPidByInodeCached(inode);
            if (pid is int p)
            {
                try
                {
                    return File.ReadAllText($"/proc/{p}/comm").Trim();
                }
                catch
                {
                    return "неизвестно";
                }
            }
        }
        catch
        {
            // best-effort
        }

        return "неизвестно";
    }

    /// <summary>Точечный поиск сокета по 5-кортежу в /proc/net/{tcp,udp}{,6}.</summary>
    private static bool TryFindInodeByTuple(
        string protocol,
        IPAddress src,
        int srcPort,
        IPAddress dst,
        int dstPort,
        out ulong inode)
    {
        inode = 0;
        var files = protocol == "UDP"
            ? new[] { "/proc/net/udp", "/proc/net/udp6" }
            : new[] { "/proc/net/tcp", "/proc/net/tcp6" };
        foreach (var file in files)
        {
            if (!File.Exists(file)) continue;
            var text = File.ReadAllText(file);
            foreach (var row in ProcNetParser.Parse(text, protocol))
            {
                if ((row.LocalPort == srcPort && row.LocalAddress.Equals(src)
                     && row.RemotePort == dstPort && row.RemoteAddress.Equals(dst))
                    || (row.LocalPort == dstPort && row.LocalAddress.Equals(dst)
                        && row.RemotePort == srcPort && row.RemoteAddress.Equals(src)))
                {
                    inode = row.Inode;
                    return true;
                }
            }
        }

        return false;
    }

    private int? FindPidByInodeCached(ulong inode)
    {
        RefreshInodeCacheIfNeeded();
        if (_inodeCache.TryGetValue(inode, out var pid))
        {
            return pid;
        }

        // при промахе — точечный поиск PID по inode, не чаще раза в 1 с
        var now = DateTimeOffset.UtcNow;
        if (now - _targetedPidAt < TargetedPidMinInterval)
        {
            return null;
        }

        _targetedPidAt = now;
        var found = FindPidByInodeTargeted(inode);
        if (found is int p)
        {
            _inodeCache[inode] = p;
            return p;
        }

        return null;
    }

    /// <summary>Один inode → PID без полного перестроения кэша.</summary>
    private static int? FindPidByInodeTargeted(ulong inode)
    {
        try
        {
            var needle = $"socket:[{inode}]";
            foreach (var dir in Directory.EnumerateDirectories("/proc"))
            {
                if (!int.TryParse(Path.GetFileName(dir), out var pid)) continue;
                var fdDir = Path.Combine(dir, "fd");
                if (!Directory.Exists(fdDir)) continue;
                string[] fds;
                try { fds = Directory.GetFiles(fdDir); }
                catch { continue; }

                foreach (var fd in fds)
                {
                    try
                    {
                        var buf = new byte[64];
                        var len = readlink(fd, buf, buf.Length);
                        if (len <= 0) continue;
                        var target = System.Text.Encoding.UTF8.GetString(buf, 0, len);
                        if (string.Equals(target, needle, StringComparison.Ordinal))
                        {
                            return pid;
                        }
                    }
                    catch { /* */ }
                }
            }
        }
        catch
        {
            // ignore
        }

        return null;
    }

    private void RefreshInodeCacheIfNeeded()
    {
        if (DateTimeOffset.UtcNow - _inodeCacheAt < InodeCacheTtl && _inodeCache.Count > 0)
        {
            return;
        }

        var map = new Dictionary<ulong, int>();
        try
        {
            foreach (var dir in Directory.EnumerateDirectories("/proc"))
            {
                if (!int.TryParse(Path.GetFileName(dir), out var pid)) continue;
                var fdDir = Path.Combine(dir, "fd");
                if (!Directory.Exists(fdDir)) continue;
                string[] fds;
                try { fds = Directory.GetFiles(fdDir); }
                catch { continue; }

                foreach (var fd in fds)
                {
                    try
                    {
                        var buf = new byte[64];
                        var len = readlink(fd, buf, buf.Length);
                        if (len <= 0) continue;
                        var target = System.Text.Encoding.UTF8.GetString(buf, 0, len);
                        if (target.StartsWith("socket:[", StringComparison.Ordinal)
                            && target.EndsWith(']')
                            && ulong.TryParse(target.AsSpan("socket:[".Length, target.Length - "socket:[".Length - 1), out var ino))
                        {
                            map.TryAdd(ino, pid);
                        }
                    }
                    catch { /* */ }
                }
            }
        }
        catch
        {
            // ignore
        }

        _inodeCache = map;
        _inodeCacheAt = DateTimeOffset.UtcNow;
    }

    private void CloseFd()
    {
        if (_fd >= 0)
        {
            close(_fd);
            _fd = -1;
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SockaddrNl
    {
        public ushort nl_family;
        public ushort nl_pad;
        public uint nl_pid;
        public uint nl_groups;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Timeval
    {
        public long tv_sec;
        public long tv_usec;
    }

    [DllImport("libc", SetLastError = true)]
    private static extern int socket(int domain, int type, int protocol);

    [DllImport("libc", SetLastError = true)]
    private static extern int bind(int sockfd, ref SockaddrNl addr, int addrlen);

    [DllImport("libc", SetLastError = true)]
    private static extern int recv(int sockfd, byte[] buf, int len, int flags);

    [DllImport("libc", SetLastError = true)]
    private static extern int close(int fd);

    [DllImport("libc", SetLastError = true)]
    private static extern int readlink(string path, byte[] buf, int bufsiz);

    [DllImport("libc", SetLastError = true)]
    private static extern int setsockopt(int sockfd, int level, int optname, ref Timeval optval, int optlen);
}
