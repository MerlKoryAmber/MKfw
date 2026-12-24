using System.Text.Json;
using MkFw.Agent;
using MkFw.Agent.Apply;
using MkFw.Agent.Monitoring;
using MkFw.Agent.Update;
using MkFw.Contracts.Agent;
using MkFw.Contracts.Apply;

namespace MkFw.Tests;

public class AgentSlimTests
{
    [Fact]
    public void Hash_baselines_match_0138()
    {
        foreach (var (name, actual, expected) in AgentHashBaselines.All())
        {
            Assert.True(actual == expected, name + ": " + actual + " != " + expected);
        }

        Assert.Equal(
            AgentHashBaselines.PortsIfacesContainers,
            StateHashes.PortsAndInterfaces(
                AgentHashBaselines.SamplePorts(),
                AgentHashBaselines.SampleIfaces(),
                AgentHashBaselines.SampleContainerPorts()));
        Assert.Equal(
            AgentHashBaselines.DesiredState,
            StableJsonHash.Sha256Hex(AgentHashBaselines.SampleDesired()));
        Assert.Equal(
            AgentHashBaselines.PortsIfacesContainers,
            StateHashes.PortsAndInterfaces(
                AgentHashBaselines.SamplePorts(),
                AgentHashBaselines.SampleIfaces(),
                AgentHashBaselines.SampleContainerPorts()));
        var rules = AgentHashBaselines.SampleRules();
        var sorted = rules.Rules!
            .OrderBy(r => StableJsonHash.CanonicalJson(r), StringComparer.Ordinal)
            .ToList();
        Assert.Equal(
            AgentHashBaselines.RulesCyrNulls,
            StableJsonHash.Sha256Hex(new
            {
                rules = sorted,
                rawText = rules.RawText,
                detailJson = rules.DetailJson,
            }));
    }

    [Fact]
    public void Json_sourcegen_roundtrip_matches_reflection_for_poll()
    {
        var req = new PollRequest
        {
            AgentVersion = "0.14.0",
            Hostname = "host",
            OsVersion = "10",
            OsName = "Alma",
            IpAddresses = ["10.0.0.5"],
            RulesHash = "aa",
            PortsHash = "bb",
            PackageFormat = "rpm",
        };
        var oldOpts = new JsonSerializerOptions
        {
            PropertyNameCaseInsensitive = true,
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        };
        var oldJson = JsonSerializer.Serialize(req, oldOpts);
        var newJson = AgentJson.SerializeApi(req);
        Assert.Equal(oldJson, newJson);
        var back = AgentJson.DeserializeApi<PollRequest>(oldJson);
        Assert.Equal(req.Hostname, back!.Hostname);
        Assert.Equal(req.PackageFormat, back.PackageFormat);
    }

    [Fact]
    public void Json_detail_windows_keys_unchanged()
    {
        var detail = new WindowsFirewallDetail
        {
            LocalPolicyModifyState = 0,
            AllowLocalFirewallRules = null,
            GpoBlocksLocalRules = false,
            Profiles = new Dictionary<string, WindowsProfileDetail>
            {
                ["Domain"] = new() { Enabled = true, DefaultInbound = "Allow", DefaultOutbound = "Allow" },
            },
        };
        var json = AgentJson.SerializeDetail(detail);
        Assert.Contains("\"localPolicyModifyState\":0", json, StringComparison.Ordinal);
        Assert.Contains("\"allowLocalFirewallRules\":null", json, StringComparison.Ordinal);
        Assert.Contains("\"defaultInbound\":\"Allow\"", json, StringComparison.Ordinal);
        Assert.DoesNotContain("LocalPolicyModifyState", json, StringComparison.Ordinal);
    }

    [Fact]
    public void Configure_agent_json_keys_unchanged()
    {
        var json = AgentJson.SerializeConfig(new AgentConfigFile
        {
            MkFwAgent = new AgentConfigSection
            {
                ServerUrl = "https://example.local:8444",
                TrustCaPath = "ca.pem",
                DataDir = "data",
                CaFingerprintSha256 = new string('b', 64),
            },
        });
        Assert.Contains("\"MkFwAgent\"", json, StringComparison.Ordinal);
        Assert.Contains("\"ServerUrl\"", json, StringComparison.Ordinal);
        Assert.DoesNotContain("\"serverUrl\"", json, StringComparison.Ordinal);
    }

    [Fact]
    public void Reads_0138_applied_rules_and_tx_and_update_state_and_netstats()
    {
        var snap = AgentJson.DeserializeStore<AppliedRulesStore.Snapshot>(State0138.Applied)!;
        Assert.Equal(3, snap.Version);
        Assert.Equal("hash-тест", snap.Hash);
        Assert.Equal("table inet mkfw {}", snap.NftRuleset);

        var tx = AgentJson.DeserializeStore<AppliedRulesStore.Transaction>(State0138.Tx)!;
        Assert.Equal(3, tx.Version);
        Assert.Equal("old", tx.Previous!.Hash);
        Assert.Contains("кириллица", tx.Pending!.WindowsRulesJson, StringComparison.Ordinal);

        var upd = AgentJson.DeserializeStore<UpdateState>(State0138.Update)!;
        Assert.Equal("0.13.8", upd.FromVersion);
        Assert.Equal(UpdateStatus.Installing, upd.Status);
        Assert.Equal("лог", upd.Detail);

        var batch = AgentJson.DeserializeApi<NetStatsBatchRequest>(State0138.Netstats.Trim())!;
        Assert.Equal("sshd", batch.Connections[0].Process);
        Assert.Equal("работает", batch.CollectorStatus);
    }

    [Fact]
    public void New_writer_is_readable_as_0138_shape()
    {
        var snap = AppliedRulesStore.FromNft(3, "hash-тест", "table inet mkfw {}");
        var json = AgentJson.SerializeStore(snap);
        Assert.Contains("\"nftRuleset\"", json, StringComparison.Ordinal);
        var back = AgentJson.DeserializeStore<AppliedRulesStore.Snapshot>(json);
        Assert.Equal("table inet mkfw {}", back!.NftRuleset);
    }

    [Fact]
    public void All_agent_json_types_are_in_context()
    {
        foreach (var t in AgentJson.RegisteredTypes)
        {
            Assert.True(HasContract(t), "нет контракта: " + t.FullName);
        }
    }

    [Fact]
    public async Task Corrupted_store_does_not_apply_nft()
    {
        var dir = Path.Combine(Path.GetTempPath(), "mkfw-slim-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            File.WriteAllText(Path.Combine(dir, "applied-rules.json"), "{ это не json");
            var fake = new FakeNft();
            var applier = new NftApplier(fake, new AppliedRulesStore(dir), new FakeFw());
            var outcome = await applier.ApplyAsync(
                AgentHashBaselines.SampleDesired(),
                "Enforce",
                "https://example.local:8444/",
                dir,
                () => new HttpClient { BaseAddress = new Uri("https://example.local:8444/") },
                containerPorts: [],
                ct: CancellationToken.None);
            Assert.Equal(nameof(ApplyResultStatus.Rejected), outcome.Status);
            Assert.Contains("повреждено", outcome.ErrorRu, StringComparison.Ordinal);
            Assert.Empty(fake.Scripts);
        }
        finally
        {
            try { Directory.Delete(dir, true); } catch { /* */ }
        }
    }

    [Fact]
    public void Selfcheck_offline_ok_and_forced_fail_exits_1()
    {
        var code = AgentSelfCheck.Run(["--offline"]);
        Assert.Equal(0, code);

        AgentSelfCheck.TestOverride = name =>
            name == "json" ? new AgentSelfCheck.CheckResult("FAIL", "json", "подмена") : null;
        try
        {
            Assert.Equal(1, AgentSelfCheck.Run(["--offline"]));
        }
        finally
        {
            AgentSelfCheck.TestOverride = null;
        }
    }

    [Fact]
    public void Selfcheck_offline_skips_os_checks()
    {
        var called = new List<string>();
        AgentSelfCheck.TestOverride = name =>
        {
            called.Add(name);
            return null;
        };
        try
        {
            AgentSelfCheck.Run(["--offline"]);
            Assert.Contains("json", called);
            Assert.Contains("hashes", called);
            Assert.DoesNotContain("com-firewall", called);
            Assert.DoesNotContain("etw", called);
            Assert.DoesNotContain("linux-nft", called);
        }
        finally
        {
            AgentSelfCheck.TestOverride = null;
        }
    }

    private static bool HasContract(Type t)
    {
        foreach (var opts in new[] { AgentJson.Api, AgentJson.Hash, AgentJson.Detail, AgentJson.Config, AgentJson.State, AgentJson.Store })
        {
            try
            {
                if (opts.GetTypeInfo(t) is not null)
                {
                    return true;
                }
            }
            catch (NotSupportedException)
            {
                // этот контекст тип не регистрирует
            }
        }

        return false;
    }

    private sealed class FakeNft : INftCmd
    {
        public List<string> Scripts { get; } = [];
        public bool IsAvailable() => true;
        public (int ExitCode, string Stdout, string Stderr) ApplyFile(string nftScript, TimeSpan timeout)
        {
            Scripts.Add(nftScript);
            return (0, "", "");
        }
        public string ListMkFwTableJson(TimeSpan timeout) => "";
        public (int ExitCode, string Stdout, string Stderr) DeleteMkFwTable(TimeSpan timeout) => (0, "", "");
        public string ListRulesetJson(TimeSpan timeout) => "";
    }

    private sealed class FakeFw : IFirewallCmd
    {
        public (int ExitCode, string Stdout, string Stderr) Run(IReadOnlyList<string> args, TimeSpan timeout) =>
            (0, "running", "");
    }

    private static class State0138
    {
        public const string Applied = """
            {
              "version": 3,
              "hash": "hash-\u0442\u0435\u0441\u0442",
              "nftRuleset": "table inet mkfw {}",
              "windowsRulesJson": null,
              "windowsProfiles": [],
              "zoneRichRules": [],
              "forwardRichRules": [],
              "policyRichRules": [],
              "defaultZone": null,
              "forwardPolicyPresent": false
            }
            """;

        public const string Tx = """
            {
              "version": 3,
              "hash": "hash-\u0442\u0435\u0441\u0442",
              "previous": {
                "version": 2,
                "hash": "old",
                "nftRuleset": "table inet mkfw { chain input {} }",
                "windowsRulesJson": null,
                "windowsProfiles": [],
                "zoneRichRules": [],
                "forwardRichRules": [],
                "policyRichRules": [],
                "defaultZone": null,
                "forwardPolicyPresent": false
              },
              "pending": {
                "version": 3,
                "hash": "win",
                "nftRuleset": null,
                "windowsRulesJson": "[{\"name\":\"MKFW-1\",\"description\":\"кириллица\",\"action\":\"Block\",\"protocol\":\"TCP\",\"localPorts\":\"22\"}]",
                "windowsProfiles": [
                  {
                    "name": "Public",
                    "profileBit": 4,
                    "enabled": true,
                    "defaultInbound": "Allow",
                    "defaultOutbound": "Allow"
                  }
                ],
                "zoneRichRules": [],
                "forwardRichRules": [],
                "policyRichRules": [],
                "defaultZone": null,
                "forwardPolicyPresent": false
              },
              "startedAtUtc": "2026-12-14T01:00:00+00:00",
              "confirmed": false
            }
            """;

        public const string Update = """
            {
              "requestId": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
              "fromVersion": "0.13.8",
              "toVersion": "0.14.0",
              "format": "rpm",
              "status": "Installing",
              "allowNoRollback": false,
              "startedAtUtc": "2026-12-14T01:02:03+00:00",
              "guardMinutes": 10,
              "guardDeadlineUtc": null,
              "guardArmed": true,
              "newPackagePath": null,
              "newPackageSha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
              "rollbackVersion": null,
              "rollbackPackagePath": null,
              "rollbackPackageSha256": null,
              "reason": null,
              "detail": "\u043B\u043E\u0433",
              "resultReported": false,
              "guardDisarmed": false,
              "cleanedUp": false
            }
            """;

        public const string Netstats =
            """{"connections":[{"direction":"Inbound","protocol":"TCP","localPort":22,"remoteAddress":"10.0.0.5","remotePort":50000,"process":"sshd","connCount":2,"firstSeenUtc":"2026-12-14T01:00:00+00:00","lastSeenUtc":"2026-12-14T01:01:00+00:00"}],"droppedKeys":0,"collectorStatus":"\u0440\u0430\u0431\u043E\u0442\u0430\u0435\u0442","collectorStatusReason":null}""";
    }
}
