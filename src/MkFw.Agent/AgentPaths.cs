using MkFw.Agent.Configuration;

namespace MkFw.Agent;

public static class AgentPaths
{
    public static string ResolveDataDir(AgentOptions opts)
    {
        if (!string.IsNullOrWhiteSpace(opts.DataDir))
        {
            return opts.DataDir.Trim();
        }

        if (OperatingSystem.IsWindows())
        {
            return Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                "MKFW", "Agent");
        }

        return "/var/lib/mkfw-agent";
    }

    public static string KeyPath(string dataDir) => Path.Combine(dataDir, "agent.key.pem");
    public static string CertPath(string dataDir) => Path.Combine(dataDir, "agent.crt.pem");
    public static string CaPath(string dataDir) => Path.Combine(dataDir, "ca.pem");
    public static string TokenPath(string dataDir) => Path.Combine(dataDir, "enroll.token");
    public static string EnrolledOkPath(string dataDir) => Path.Combine(dataDir, "enrolled.ok");
    public static string HostIdPath(string dataDir) => Path.Combine(dataDir, "host.id");

    /// <summary>Самообновление: скачанные пакеты, скрипты установки/сторожа, логи (в каталоге данных, не в общем temp).</summary>
    public static string UpdatesDir(string dataDir) => Path.Combine(dataDir, "updates");
    public static string UpdateStatePath(string dataDir) => Path.Combine(dataDir, "update-state.json");

    /// <summary>Отметка «новая версия жива»: пишет агент после первого успешного опроса; сторож её проверяет.</summary>
    public static string UpdateOkPath(string dataDir) => Path.Combine(dataDir, "update-ok");

    /// <summary>Linux: /etc/mkfw-agent/agent.json; Windows: ProgramData\MKFW\Agent\agent.json.</summary>
    public static string ResolveConfigPath()
    {
        if (OperatingSystem.IsWindows())
        {
            return Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                "MKFW", "Agent", "agent.json");
        }

        return "/etc/mkfw-agent/agent.json";
    }
}
