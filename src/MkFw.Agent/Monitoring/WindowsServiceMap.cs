using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace MkFw.Agent.Monitoring;

/// <summary>Имя службы по PID через EnumServicesStatusEx (без WMI Win32_Service).</summary>
[SupportedOSPlatform("windows")]
public static class WindowsServiceMap
{
    private const int ScManagerEnumerateService = 0x0004;
    private const int ScEnumProcessInfo = 0;
    private const int ServiceWin32 = 0x00000030;
    private const int ServiceStateAll = 0x00000003;
    private const int ErrorMoreData = 234;

    public static Dictionary<int, string> LoadPidMap()
    {
        var map = new Dictionary<int, string>();
        var scm = OpenSCManager(null, null, ScManagerEnumerateService);
        if (scm == IntPtr.Zero)
        {
            return map;
        }

        try
        {
            var resume = 0;
            var bufSize = 64 * 1024;
            var buffer = Marshal.AllocHGlobal(bufSize);
            try
            {
                while (true)
                {
                    var ok = EnumServicesStatusEx(
                        scm,
                        ScEnumProcessInfo,
                        ServiceWin32,
                        ServiceStateAll,
                        buffer,
                        bufSize,
                        out var needed,
                        out var returned,
                        ref resume,
                        null);
                    if (!ok)
                    {
                        var err = Marshal.GetLastWin32Error();
                        if (err != ErrorMoreData || (returned <= 0 && needed <= 0))
                        {
                            break;
                        }

                        if (returned <= 0)
                        {
                            // не влезла ни одна строка — больше буфер, та же позиция (resume)
                            var bigger = bufSize + needed;
                            Marshal.FreeHGlobal(buffer);
                            buffer = IntPtr.Zero;
                            buffer = Marshal.AllocHGlobal(bigger);
                            bufSize = bigger;
                            continue;
                        }

                        // часть строк пришла — разобрать их ниже, остальное следующим вызовом с resume
                    }

                    var stride = Marshal.SizeOf<EnumServiceStatusProcess>();
                    for (var i = 0; i < returned; i++)
                    {
                        var row = Marshal.PtrToStructure<EnumServiceStatusProcess>(buffer + i * stride);
                        if (row.ServiceStatusProcess.ProcessId == 0)
                        {
                            continue;
                        }

                        var name = row.ServiceName != IntPtr.Zero
                            ? Marshal.PtrToStringUni(row.ServiceName)
                            : null;
                        if (string.IsNullOrWhiteSpace(name))
                        {
                            continue;
                        }

                        var pid = (int)row.ServiceStatusProcess.ProcessId;
                        map.TryAdd(pid, name);
                    }

                    if (ok)
                    {
                        break;
                    }
                }
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }
        finally
        {
            CloseServiceHandle(scm);
        }

        return map;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatusProcess
    {
        public uint ServiceType;
        public uint CurrentState;
        public uint ControlsAccepted;
        public uint Win32ExitCode;
        public uint ServiceSpecificExitCode;
        public uint CheckPoint;
        public uint WaitHint;
        public uint ProcessId;
        public uint ServiceFlags;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct EnumServiceStatusProcess
    {
        public IntPtr ServiceName;
        public IntPtr DisplayName;
        public ServiceStatusProcess ServiceStatusProcess;
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenSCManager(string? machineName, string? databaseName, int desiredAccess);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool CloseServiceHandle(IntPtr handle);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool EnumServicesStatusEx(
        IntPtr scm,
        int infoLevel,
        int serviceType,
        int serviceState,
        IntPtr services,
        int bufSize,
        out int bytesNeeded,
        out int servicesReturned,
        ref int resumeHandle,
        string? groupName);
}
