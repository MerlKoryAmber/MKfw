using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Runtime.Versioning;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Parsers.Kernel;
using Microsoft.Diagnostics.Tracing.Session;

namespace MkFw.Agent.Monitoring;

/// <summary>ETW Kernel Network: TCP Connect/Accept; UDP — первое наблюдение пары.</summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsEtwCollector : IDisposable
{
    private const string SessionName = "MkFw-NetStats";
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

            _session.Source.Kernel.TcpIpConnect += data =>
                Observe("Outbound", "TCP", data.sport, FormatIp(data.daddr), data.dport, data.ProcessID, data.ProcessName);
            _session.Source.Kernel.TcpIpAccept += data =>
                Observe("Inbound", "TCP", data.dport, FormatIp(data.saddr), data.sport, data.ProcessID, data.ProcessName);

            _session.Source.Kernel.UdpIpSend += data =>
                ObserveUdp("Outbound", data.sport, FormatIp(data.daddr), data.dport, data.ProcessID, data.ProcessName);
            _session.Source.Kernel.UdpIpRecv += data =>
                ObserveUdp("Inbound", data.dport, FormatIp(data.saddr), data.sport, data.ProcessID, data.ProcessName);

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
    }

    private void ObserveUdp(
        string hintedDirection,
        int localPort,
        string? remote,
        int remotePort,
        int pid,
        string? processName)
    {
        var pairKey = (Proto: "UDP", Local: localPort.ToString(), LPort: localPort, Remote: remote ?? "", RPort: remotePort);
        if (!_udpSeen.TryAdd(pairKey, 0))
        {
            return;
        }

        var direction = ResolveUdpDirection(localPort, hintedDirection);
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
        if (!string.IsNullOrWhiteSpace(processName) && !string.Equals(processName, "Unknown", StringComparison.OrdinalIgnoreCase))
        {
            // имя из ETW — уточняем путь из кэша при наличии
            var cached = TryGetCachedPath(pid);
            return cached ?? processName;
        }

        return TryGetCachedPath(pid) ?? "неизвестно";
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
            try { path = p.MainModule?.FileName ?? p.ProcessName; }
            catch { path = p.ProcessName; }
            _processCache[pid] = (path, now);
            return path;
        }
        catch
        {
            return null;
        }
    }

    private static string? FormatIp(IPAddress addr) => addr.ToString();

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
