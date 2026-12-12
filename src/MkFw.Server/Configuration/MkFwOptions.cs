namespace MkFw.Server.Configuration;

public sealed class MkFwOptions
{
    public const string SectionName = "MkFw";

    public int PanelPort { get; set; } = 8443;

    public int AgentPort { get; set; } = 8444;

    /// <summary>
    /// Каталог данных (БД, PKI). Linux по умолчанию — /var/lib/mkfw; Windows-разработка — ./data.
    /// </summary>
    public string DataDir { get; set; } =
        OperatingSystem.IsWindows() ? "./data" : "/var/lib/mkfw";
}
