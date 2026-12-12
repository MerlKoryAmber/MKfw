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
    public static string TokenPath(string dataDir) => Path.Combine(dataDir, "enroll.token");
    public static string EnrolledOkPath(string dataDir) => Path.Combine(dataDir, "enrolled.ok");
    public static string HostIdPath(string dataDir) => Path.Combine(dataDir, "host.id");
}
