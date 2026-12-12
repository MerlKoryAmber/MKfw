using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Runtime.Versioning;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Session;

namespace MkFw.Agent.Monitoring;

/// <summary>ETW Kernel Network: TCP Connect/Accept (IPv4/IPv6); UDP — первое наблюдение пары.</summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsEtwCollector : IDisposable
{
    private const string SessionName = "MkFw-NetStats";
    private const int MaxUdpSeen = 50_000;
    private static readonly TimeSpan ProcessCacheTtl = TimeSpan.FromSeconds(60);

    private readonly NetStatsAggregator _agg;
    private readonly ILogger _logger;
    private readonly ConcurrentDictionary<(string Proto, string Local, int LPort, string Remote, int RPort), byte> _udpSeen = new();
    private readonly ConcurrentDictionary<int, (string Path, DateTimeOffset At)> _processCache = new();
    private TraceEventSession? _session;
    private Task? _loop;
    private CancellationTokenSource? _cts;
    private HashSet<int> _listeningPorts = [];
    private readonly object _portsGate = new();

    public string? UnavailableReason { get; private set; }

    public WindowsEtwCollector(NetStatsAggregator agg, ILogger logger)
    {
        _agg = agg;
        _logger = logger;
    }

    public void UpdateListeningPorts(IEnumerable<int> ports)
    {
        lock (_portsGate)
        {
            _listeningPorts = ports.ToHashSet();
        }
    }

    public bool TryStart()
    {
        try
        {
            StopOrphanSessions();
            _session = new TraceEventSession(SessionName);
            _session.EnableKernelProvider(KernelTraceEventParser.Keywords.NetworkTCPIP);
            _cts = new CancellationTokenSource();

            var k = _session.Source.Kernel;

            k.TcpIpConnect += data =>
            {
                var m = WindowsEtwConnectionMapper.MapTcp(false, data.sport, data.saddr, data.dport, data.daddr);
                Observe(m.Direction, "TCP", m.LocalPort, m.RemoteAddress, m.RemotePort, data.ProcessID, data.ProcessName);
            };
            k.TcpIpAccept += data =>
            {
                var m = WindowsEtwConnectionMapper.MapTcp(true, data.sport, data.saddr, data.dport, data.daddr);
                Observe(m.Direction, "TCP", m.LocalPort, m.RemoteAddress, m.RemotePort, data.ProcessID, data.ProcessName);
            };
            k.TcpIpConnectIPV6 += data =>
            {
                var m = WindowsEtwConnectionMapper.MapTcp(false, data.sport, data.saddr, data.dport, data.daddr);
                Observe(m.Direction, "TCP", m.LocalPort, m.RemoteAddress, m.RemotePort, data.ProcessID, data.ProcessName);
            };
            k.TcpIpAcceptIPV6 += data =>
            {
                var m = WindowsEtwConnectionMapper.MapTcp(true, data.sport, data.saddr, data.dport, data.daddr);
                Observe(m.Direction, "TCP", m.LocalPort, m.RemoteAddress, m.RemotePort, data.ProcessID, data.ProcessName);
            };

            k.UdpIpSend += data =>
                ObserveUdp(false, data.sport, data.daddr, data.dport, data.ProcessID, data.ProcessName);
            k.UdpIpRecv += data =>
                ObserveUdp(true, data.sport, data.daddr, data.dport, data.ProcessID, data.ProcessName);
            k.UdpIpSendIPV6 += data =>
                ObserveUdp(false, data.sport, data.daddr, data.dport, data.ProcessID, data.ProcessName);
            k.UdpIpRecvIPV6 += data =>
                ObserveUdp(true, data.sport, data.daddr, data.dport, data.ProcessID, data.ProcessName);

            _loop = Task.Run(() =>
            {
                try
                {
                    _session.Source.Process();
                }
                catch (Exception ex) when (!_cts.IsCancellationRequested)
                {
                    _logger.LogWarning(ex, "ETW session остановлена");
                }
            }, _cts.Token);

            UnavailableReason = null;
            return true;
        }
        catch (Exception ex)
        {
            UnavailableReason = "ETW недоступен: " + ex.Message;
            _logger.LogInformation(ex, "ETW Kernel Network недоступен");
            Dispose();
            return false;
        }
    }

    public void Stop() => Dispose();

    public void Dispose()
    {
        try { _cts?.Cancel(); } catch { /* */ }
        try { _session?.Source.StopProcessing(); } catch { /* */ }
        try { _session?.Dispose(); } catch { /* */ }
        _session = null;
        try { _loop?.Wait(TimeSpan.FromSeconds(2)); } catch { /* */ }
        _cts?.Dispose();
        _cts = null;
        _loop = null;
        _udpSeen.Clear();
    }

    private void ObserveUdp(
        bool inboundHint,
        int localPort,
        IPAddress remoteAddr,
        int remotePort,
        int pid,
        string? processName)
    {
        var remote = WindowsEtwConnectionMapper.FormatIp(remoteAddr);
        var pairKey = (Proto: "UDP", Local: localPort.ToString(), LPort: localPort, Remote: remote, RPort: remotePort);
        if (_udpSeen.Count >= MaxUdpSeen)
        {
            _udpSeen.Clear();
        }

        if (!_udpSeen.TryAdd(pairKey, 0))
        {
            return;
        }

        var hinted = inboundHint ? "Inbound" : "Outbound";
        var direction = ResolveUdpDirection(localPort, hinted);
        Observe(direction, "UDP", localPort, remote, remotePort, pid, processName);
    }

    private string ResolveUdpDirection(int localPort, string hinted)
    {
        lock (_portsGate)
        {
            if (_listeningPorts.Contains(localPort))
            {
                return "Inbound";
            }
        }

        // эфемерный локальный → исходящая; иначе — намёк события
        if (localPort >= 49152)
        {
            return "Outbound";
        }

        return hinted;
    }

    private void Observe(
        string direction,
        string protocol,
        int? localPort,
        string? remote,
        int? remotePort,
        int pid,
        string? processName)
    {
        var process = ResolveProcess(pid, processName);
        _agg.Observe(direction, protocol, localPort, remote, remotePort, process);
    }

    private string ResolveProcess(int pid, string? processName)
    {
        if (pid == 4)
        {
            return "System";
        }

        // всегда полный путь из кэша/ОС; имя из события — только запасной вариант
        var path = TryGetCachedPath(pid);
        if (!string.IsNullOrWhiteSpace(path))
        {
            return path;
        }

        if (!string.IsNullOrWhiteSpace(processName)
            && !string.Equals(processName, "Unknown", StringComparison.OrdinalIgnoreCase))
        {
            return processName;
        }

        return "неизвестно";
    }

    private string? TryGetCachedPath(int pid)
    {
        if (pid <= 0) return null;
        var now = DateTimeOffset.UtcNow;
        if (_processCache.TryGetValue(pid, out var entry) && now - entry.At < ProcessCacheTtl)
        {
            return entry.Path;
        }

        try
        {
            using var p = Process.GetProcessById(pid);
            string path;
            try
            {
                path = p.MainModule?.FileName ?? p.ProcessName;
            }
            catch
            {
                path = p.ProcessName;
            }

            if (string.IsNullOrWhiteSpace(path))
            {
                return null;
            }

            _processCache[pid] = (path, now);
            return path;
        }
        catch
        {
            return null;
        }
    }

    private static void StopOrphanSessions()
    {
        try
        {
            foreach (var name in TraceEventSession.GetActiveSessionNames())
            {
                if (name.Equals(SessionName, StringComparison.OrdinalIgnoreCase)
                    || name.StartsWith(SessionName + "-", StringComparison.OrdinalIgnoreCase))
                {
                    try
                    {
                        // конструктор с существующим именем останавливает прежнюю сессию
                        using var s = new TraceEventSession(name);
                    }
                    catch { /* */ }
                }
            }
        }
        catch
        {
            // GetActiveSessionNames может требовать прав
        }
    }
}
