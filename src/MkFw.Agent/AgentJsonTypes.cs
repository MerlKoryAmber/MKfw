using System.Text.Json.Serialization;

namespace MkFw.Agent;

/// <summary>DetailJson Windows-снимка. Имена полей совпадают с прежним Dictionary.</summary>
public sealed class WindowsFirewallDetail
{
    [JsonPropertyName("localPolicyModifyState")]
    public int LocalPolicyModifyState { get; set; }

    [JsonPropertyName("allowLocalFirewallRules")]
    public bool? AllowLocalFirewallRules { get; set; }

    [JsonPropertyName("gpoBlocksLocalRules")]
    public bool GpoBlocksLocalRules { get; set; }

    [JsonPropertyName("gpoBlockReasonRu")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? GpoBlockReasonRu { get; set; }

    [JsonPropertyName("profiles")]
    public Dictionary<string, WindowsProfileDetail> Profiles { get; set; } = new(StringComparer.Ordinal);
}

public sealed class WindowsProfileDetail
{
    [JsonPropertyName("enabled")]
    public bool Enabled { get; set; }

    [JsonPropertyName("defaultInbound")]
    public string DefaultInbound { get; set; } = "";

    [JsonPropertyName("defaultOutbound")]
    public string DefaultOutbound { get; set; } = "";
}

/// <summary>Файл agent.json, который пишет <c>configure</c>.</summary>
public sealed class AgentConfigFile
{
    public AgentConfigSection MkFwAgent { get; set; } = new();
}

public sealed class AgentConfigSection
{
    public string ServerUrl { get; set; } = "";

    public string TrustCaPath { get; set; } = "";

    public string DataDir { get; set; } = "";

    public string CaFingerprintSha256 { get; set; } = "";
}
