using System.Net;
using System.Text.Json;
using MkFw.Agent;
using MkFw.Agent.Apply;
using MkFw.Agent.Update;
using MkFw.Contracts.Agent;
using MkFw.Contracts.Apply;

namespace MkFw.Tests;

public class AgentSlimJsonCompatTests
{
    private static readonly JsonSerializerOptions OldApi = new()
    {
        PropertyNameCaseInsensitive = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
    };

    private static readonly JsonSerializerOptions OldStore = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true,
    };

    private static readonly JsonSerializerOptions OldState = new()
    {
        PropertyNameCaseInsensitive = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull,
    };

    [Fact]
    public void Json_old_and_new_match_for_each_registered_type()
    {
        foreach (var sample in AgentJsonSamples.All())
        {
            switch (sample)
            {
                case AgentConfigFile v:
                    var oldCfg = JsonSerializer.Serialize(
                        new Dictionary<string, object>
                        {
                            ["MkFwAgent"] = new Dictionary<string, string>
                            {
                                ["ServerUrl"] = v.MkFwAgent.ServerUrl,
                                ["TrustCaPath"] = v.MkFwAgent.TrustCaPath,
                                ["DataDir"] = v.MkFwAgent.DataDir,
                                ["CaFingerprintSha256"] = v.MkFwAgent.CaFingerprintSha256,
                            },
                        },
                        new JsonSerializerOptions { WriteIndented = true });
                    Assert.Equal(oldCfg, AgentJson.SerializeConfig(v));
                    break;
                case WindowsFirewallDetail v:
                    var detailJson = AgentJson.SerializeDetail(v);
                    Assert.Contains("\"localPolicyModifyState\"", detailJson, StringComparison.Ordinal);
                    var back = JsonSerializer.Deserialize<WindowsFirewallDetail>(detailJson);
                    Assert.Equal(v.LocalPolicyModifyState, back!.LocalPolicyModifyState);
                    Assert.Equal(v.Profiles["Domain"].DefaultInbound, back.Profiles["Domain"].DefaultInbound);
                    break;
                case Dictionary<string, string?> v:
                    Assert.Equal(JsonSerializer.Serialize(v), AgentJson.SerializeDetail(v));
                    break;
                case AppliedRulesStore.Snapshot v:
                    Assert.Equal(JsonSerializer.Serialize(v, OldStore), AgentJson.SerializeStore(v));
                    break;
                case AppliedRulesStore.Transaction v:
                    Assert.Equal(JsonSerializer.Serialize(v, OldStore), AgentJson.SerializeStore(v));
                    break;
                case UpdateState v:
                    var oldUpd = new JsonSerializerOptions
                    {
                        PropertyNameCaseInsensitive = true,
                        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
                        WriteIndented = true,
                    };
                    Assert.Equal(JsonSerializer.Serialize(v, oldUpd), AgentJson.SerializeStore(v));
                    break;
                case RulesHashInput v:
                    Assert.Equal(
                        JsonSerializer.Serialize(v, new JsonSerializerOptions
                        {
                            PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
                            DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull,
                        }),
                        JsonSerializer.Serialize(v, AgentJson.Hash));
                    break;
                case PortsInterfacesHashInput v:
                    Assert.Equal(
                        JsonSerializer.Serialize(v, new JsonSerializerOptions
                        {
                            PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
                            DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull,
                        }),
                        JsonSerializer.Serialize(v, AgentJson.Hash));
                    break;
                case AgentStateRequest v:
                    Assert.Equal(JsonSerializer.Serialize(v, OldApi), AgentJson.SerializeApi(v));
                    Assert.Equal(JsonSerializer.Serialize(v, OldState), SerializeState(v));
                    break;
                default:
                    AssertApiMatch(sample);
                    break;
            }
        }
    }

    [Fact]
    public void Writer_014_store_json_is_readable_as_0138()
    {
        var snap = AppliedRulesStore.FromNft(3, "hash-тест", "table inet mkfw {}");
        var json = AgentJson.SerializeStore(snap);
        var old = JsonSerializer.Deserialize<AppliedRulesStore.Snapshot>(json, OldStore);
        Assert.Equal(3, old!.Version);
        Assert.Equal("hash-тест", old.Hash);

        var upd = new UpdateState
        {
            RequestId = Guid.Parse("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"),
            FromVersion = "0.13.8",
            ToVersion = "0.14.0",
            Format = "rpm",
            Status = UpdateStatus.Installing,
            Detail = "лог",
        };
        var uj = AgentJson.SerializeStore(upd);
        var oldU = JsonSerializer.Deserialize<UpdateState>(uj, OldStore);
        Assert.Equal("0.13.8", oldU!.FromVersion);
        Assert.Equal("лог", oldU.Detail);
    }

    [Fact]
    public void Invalid_desired_json_throws()
    {
        Assert.ThrowsAny<JsonException>(() => AgentJson.DeserializeApi<DesiredStateDto>("{ нет"));
    }

    [Fact]
    public async Task Corrupted_windows_store_does_not_replace_rules()
    {
        var dir = Path.Combine(Path.GetTempPath(), "mkfw-slim-win-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            File.WriteAllText(Path.Combine(dir, "applied-rules.json"), "{ это не json");
            var fw = new FakeWin();
            var applier = new WindowsFirewallApplier(fw, new AppliedRulesStore(dir));
            var outcome = await applier.ApplyAsync(
                AgentHashBaselines.SampleDesired(),
                "Enforce",
                "https://10.0.0.5:8444/",
                dir,
                () => new HttpClient { BaseAddress = new Uri("https://10.0.0.5:8444/") });
            Assert.Equal(nameof(ApplyResultStatus.Rejected), outcome.Status);
            Assert.Contains("повреждено", outcome.ErrorRu, StringComparison.Ordinal);
            Assert.Equal(0, fw.ReplaceCalls);
        }
        finally
        {
            try { Directory.Delete(dir, true); } catch { /* */ }
        }
    }

    private static void AssertApiMatch(object sample)
    {
        var type = sample.GetType();
        var oldJson = JsonSerializer.Serialize(sample, type, OldApi);
        var newJson = SerializeApiObject(sample);
        Assert.Equal(oldJson, newJson);
    }

    private static string SerializeApiObject(object sample) => sample switch
    {
        EnrollRequest v => AgentJson.SerializeApi(v),
        EnrollResponse v => AgentJson.SerializeApi(v),
        PollRequest v => AgentJson.SerializeApi(v),
        PollResponse v => AgentJson.SerializeApi(v),
        RenewRequest v => AgentJson.SerializeApi(v),
        RenewResponse v => AgentJson.SerializeApi(v),
        AgentUpdateDto v => AgentJson.SerializeApi(v),
        UpdateResultRequest v => AgentJson.SerializeApi(v),
        FirewallPayload v => AgentJson.SerializeApi(v),
        FirewallRuleDto v => AgentJson.SerializeApi(v),
        ListeningPortDto v => AgentJson.SerializeApi(v),
        HostInterfaceDto v => AgentJson.SerializeApi(v),
        ContainerPortMapDto v => AgentJson.SerializeApi(v),
        NetStatsBatchRequest v => AgentJson.SerializeApi(v),
        NetConnectionDto v => AgentJson.SerializeApi(v),
        DesiredStateDto v => AgentJson.SerializeApi(v),
        CompiledFirewallRule v => AgentJson.SerializeApi(v),
        ApplyResultRequest v => AgentJson.SerializeApi(v),
        ConfirmRequest v => AgentJson.SerializeApi(v),
        WindowsFirewallRuleSpec v => AgentJson.SerializeApi(v),
        List<WindowsFirewallRuleSpec> v => AgentJson.SerializeApi(v),
        WindowsProfileState v => AgentJson.SerializeApi(v),
        _ => throw new InvalidOperationException("нет сериализации: " + sample.GetType().FullName),
    };

    private static string SerializeState(AgentStateRequest v) =>
        JsonSerializer.Serialize(v, AgentJson.TypeInfo<AgentStateRequest>(AgentJson.State));

    private sealed class FakeWin : IWindowsFirewall
    {
        public bool LocalRulesBlockedByGpo => false;
        public string? GpoBlockReasonRu => null;
        public int ReplaceCalls { get; private set; }
        public IReadOnlyList<WindowsProfileState> GetProfiles() => [];
        public void SetProfiles(IReadOnlyList<WindowsProfileState> profiles) { }
        public void ApplyTransparentEnable(IReadOnlyList<WindowsProfileState> current) { }
        public IReadOnlyList<WindowsFirewallRuleSpec> ListMkFwRules() => [];
        public void ReplaceMkFwRules(IReadOnlyList<WindowsFirewallRuleSpec> rules) => ReplaceCalls++;
        public void RemoveMkFwRules() { }
        public bool AnyProfileDefaultInboundBlock() => false;
    }
}
