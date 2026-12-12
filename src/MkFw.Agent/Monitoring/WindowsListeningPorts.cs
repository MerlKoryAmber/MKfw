using System.Diagnostics;
using System.Net;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using MkFw.Contracts.Agent;

namespace MkFw.Agent.Monitoring;

internal static class WindowsListeningPorts
{
    private const int AfInet = 2;
    private const int AfInet6 = 23;
    private const int TcpTableOwnerPidAll = 5;
    private const int UdpTableOwnerPid = 1;

    [SupportedOSPlatform("windows")]
    public static IReadOnlyList<ListeningPortDto> Collect(ILogger? logger)
    {
        var result = new List<ListeningPortDto>();
        CollectTcp(AfInet, result);
        CollectTcp(AfInet6, result);
        CollectUdp(AfInet, result);
        CollectUdp(AfInet6, result);
        return result;
    }

    [SupportedOSPlatform("windows")]
    private static void CollectTcp(int af, List<ListeningPortDto> result)
    {
        var size = 0;
        GetExtendedTcpTable(IntPtr.Zero, ref size, true, af, TcpTableOwnerPidAll, 0);
        var buffer = Marshal.AllocHGlobal(size);
        try
        {
            if (GetExtendedTcpTable(buffer, ref size, true, af, TcpTableOwnerPidAll, 0) != 0)
            {
                return;
            }

            var num = Marshal.ReadInt32(buffer);
            var rowSize = af == AfInet ? 24 : 56; // MIB_TCPROW_OWNER_PID / MIB_TCP6ROW_OWNER_PID approx
            var offset = 4;
            for (var i = 0; i < num; i++)
            {
                var rowPtr = buffer + offset + i * rowSize;
                int state, localPort, pid;
                IPAddress local;
                if (af == AfInet)
                {
                    state = Marshal.ReadInt32(rowPtr);
                    var localAddr = unchecked((uint)Marshal.ReadInt32(rowPtr, 4));
                    localPort = (ushort)IPAddress.NetworkToHostOrder((short)Marshal.ReadInt32(rowPtr, 8));
                    pid = Marshal.ReadInt32(rowPtr, 20);
                    local = new IPAddress(BitConverter.GetBytes(localAddr));
                }
                else
                {
                    // MIB_TCP6ROW_OWNER_PID: localAddr[16], localScopeId, localPort, remote..., state, pid
                    var addrBytes = new byte[16];
                    Marshal.Copy(rowPtr, addrBytes, 0, 16);
                    local = new IPAddress(addrBytes);
                    localPort = (ushort)IPAddress.NetworkToHostOrder((short)Marshal.ReadInt32(rowPtr, 20));
                    state = Marshal.ReadInt32(rowPtr, 48);
                    pid = Marshal.ReadInt32(rowPtr, 52);
                }

                // MIB_TCP_STATE_LISTEN = 2
                if (state != 2)
                {
                    continue;
                }

                var (name, path, svc) = ResolveProcess(pid);
                result.Add(new ListeningPortDto
                {
                    Protocol = "TCP",
                    Address = local.ToString(),
                    Port = localPort,
                    ProcessName = name,
                    ProcessPath = path,
                    Service = svc,
                    Pid = pid,
                });
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    [SupportedOSPlatform("windows")]
    private static void CollectUdp(int af, List<ListeningPortDto> result)
    {
        var size = 0;
        GetExtendedUdpTable(IntPtr.Zero, ref size, true, af, UdpTableOwnerPid, 0);
        var buffer = Marshal.AllocHGlobal(size);
        try
        {
            if (GetExtendedUdpTable(buffer, ref size, true, af, UdpTableOwnerPid, 0) != 0)
            {
                return;
            }

            var num = Marshal.ReadInt32(buffer);
            var rowSize = af == AfInet ? 12 : 28;
            for (var i = 0; i < num; i++)
            {
                var rowPtr = buffer + 4 + i * rowSize;
                int localPort, pid;
                IPAddress local;
                if (af == AfInet)
                {
                    var localAddr = unchecked((uint)Marshal.ReadInt32(rowPtr));
                    localPort = (ushort)IPAddress.NetworkToHostOrder((short)Marshal.ReadInt32(rowPtr, 4));
                    pid = Marshal.ReadInt32(rowPtr, 8);
                    local = new IPAddress(BitConverter.GetBytes(localAddr));
                }
                else
                {
                    var addrBytes = new byte[16];
                    Marshal.Copy(rowPtr, addrBytes, 0, 16);
                    local = new IPAddress(addrBytes);
                    localPort = (ushort)IPAddress.NetworkToHostOrder((short)Marshal.ReadInt32(rowPtr, 20));
                    pid = Marshal.ReadInt32(rowPtr, 24);
                }

                var (name, path, svc) = ResolveProcess(pid);
                result.Add(new ListeningPortDto
                {
                    Protocol = "UDP",
                    Address = local.ToString(),
                    Port = localPort,
                    ProcessName = name,
                    ProcessPath = path,
                    Service = svc,
                    Pid = pid,
                });
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    [SupportedOSPlatform("windows")]
    private static (string? Name, string? Path, string? Service) ResolveProcess(int pid)
    {
        if (pid <= 0)
        {
            return (null, null, null);
        }

        string? name = null;
        string? path = null;
        try
        {
            using var p = Process.GetProcessById(pid);
            name = p.ProcessName;
            try { path = p.MainModule?.FileName; } catch { /* access */ }
        }
        catch
        {
            // gone
        }

        string? service = null;
        try
        {
            using var searcher = new System.Management.ManagementObjectSearcher(
                $"SELECT Name FROM Win32_Service WHERE ProcessId={pid}");
            foreach (var o in searcher.Get())
            {
                using (o)
                {
                    service = o["Name"]?.ToString();
                    break;
                }
            }
        }
        catch
        {
            // ignore
        }

        return (name, path, service);
    }

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(
        IntPtr pTcpTable,
        ref int dwOutBufLen,
        bool sort,
        int ipVersion,
        int tblClass,
        uint reserved);

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedUdpTable(
        IntPtr pUdpTable,
        ref int dwOutBufLen,
        bool sort,
        int ipVersion,
        int tblClass,
        uint reserved);
}
