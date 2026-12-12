using System.Runtime.InteropServices;
using System.Text;
using MkFw.Contracts.Agent;

namespace MkFw.Agent.Monitoring;

internal static class LinuxListeningPorts
{
    // TCP_LISTEN = 0A
    private const int TcpListen = 0x0A;

    public static IReadOnlyList<ListeningPortDto> Collect(ILogger? logger)
    {
        var inodeToPid = BuildInodeMap();
        var result = new List<ListeningPortDto>();
        CollectFile("/proc/net/tcp", "TCP", TcpListen, inodeToPid, result, logger);
        CollectFile("/proc/net/tcp6", "TCP", TcpListen, inodeToPid, result, logger);
        CollectFile("/proc/net/udp", "UDP", -1, inodeToPid, result, logger);
        CollectFile("/proc/net/udp6", "UDP", -1, inodeToPid, result, logger);
        return result;
    }

    private static void CollectFile(
        string path,
        string protocol,
        int requiredState,
        Dictionary<ulong, int> inodeToPid,
        List<ListeningPortDto> result,
        ILogger? logger)
    {
        if (!File.Exists(path))
        {
            return;
        }

        string text;
        try
        {
            text = File.ReadAllText(path);
        }
        catch (Exception ex)
        {
            logger?.LogDebug(ex, "Не удалось прочитать {Path}", path);
            return;
        }

        foreach (var row in ProcNetParser.Parse(text, protocol))
        {
            if (requiredState >= 0 && row.State != requiredState)
            {
                continue;
            }

            // UDP: слушающие — remote 0
            if (protocol == "UDP" && row.RemotePort != 0)
            {
                continue;
            }

            inodeToPid.TryGetValue(row.Inode, out var pid);
            string? name = null;
            string? exe = null;
            string? unit = null;
            if (pid > 0)
            {
                (name, exe) = ReadProcess(pid);
                unit = TrySystemdUnit(pid);
            }

            result.Add(new ListeningPortDto
            {
                Protocol = protocol,
                Address = ProcNetParser.FormatAddress(row.LocalAddress),
                Port = row.LocalPort,
                ProcessName = name,
                ProcessPath = exe,
                Service = unit,
                Pid = pid > 0 ? pid : null,
            });
        }
    }

    private static Dictionary<ulong, int> BuildInodeMap()
    {
        var map = new Dictionary<ulong, int>();
        foreach (var dir in Directory.EnumerateDirectories("/proc"))
        {
            var baseName = Path.GetFileName(dir);
            if (!int.TryParse(baseName, out var pid))
            {
                continue;
            }

            var fdDir = Path.Combine(dir, "fd");
            if (!Directory.Exists(fdDir))
            {
                continue;
            }

            string[] fds;
            try
            {
                fds = Directory.GetFiles(fdDir);
            }
            catch
            {
                continue;
            }

            foreach (var fd in fds)
            {
                try
                {
                    var target = LinuxReadLink(fd);
                    if (target is null || !target.StartsWith("socket:[", StringComparison.Ordinal))
                    {
                        continue;
                    }

                    var inodeStr = target["socket:[".Length..].TrimEnd(']');
                    if (ulong.TryParse(inodeStr, out var inode))
                    {
                        map.TryAdd(inode, pid);
                    }
                }
                catch
                {
                    // skip
                }
            }
        }

        return map;
    }

    private static string? LinuxReadLink(string path)
    {
        var buf = new byte[256];
        var len = readlink(path, buf, buf.Length);
        if (len <= 0)
        {
            return null;
        }

        return Encoding.UTF8.GetString(buf, 0, len);
    }

    [DllImport("libc", SetLastError = true)]
    private static extern int readlink(string path, byte[] buf, int bufsiz);

    private static (string? Name, string? Exe) ReadProcess(int pid)
    {
        string? name = null;
        try
        {
            name = File.ReadAllText($"/proc/{pid}/comm").Trim();
        }
        catch { /* */ }

        string? exe = null;
        try
        {
            exe = LinuxReadLink($"/proc/{pid}/exe");
        }
        catch { /* */ }

        return (name, exe);
    }

    private static string? TrySystemdUnit(int pid)
    {
        try
        {
            var (code, output, _) = ProcessRunner.Run("systemctl", ["status", pid.ToString()], TimeSpan.FromSeconds(2));
            if (code != 0 && string.IsNullOrWhiteSpace(output))
            {
                return null;
            }

            // ● name.service …
            foreach (var line in output.Split('\n'))
            {
                var t = line.Trim();
                if (t.Contains(".service", StringComparison.Ordinal) && t.Contains('●', StringComparison.Ordinal))
                {
                    var parts = t.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
                    return parts.FirstOrDefault(x => x.EndsWith(".service", StringComparison.Ordinal));
                }
            }
        }
        catch
        {
            // ignore
        }

        return null;
    }
}
