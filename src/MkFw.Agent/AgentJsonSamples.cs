using MkFw.Agent.Apply;
using MkFw.Agent.Update;
using MkFw.Contracts.Agent;
using MkFw.Contracts.Apply;

namespace MkFw.Agent;

/// <summary>Непустые образцы всех JSON-типов агента для selfcheck.</summary>
public static class AgentJsonSamples
{
    public static IEnumerable<object> All()
    {
        yield return new EnrollRequest
        {
            Token = "tok",
            MachineId = "mid",
            Hostname = "host",
            OsFamily = "Linux",
            OsName = "Alma",
            OsVersion = "10",
            AgentVersion = "0.14.0",
            IpAddresses = ["10.0.0.5"],
            CsrPem = "csr",
        };
        yield return new EnrollResponse
        {
            HostId = Guid.Parse("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"),
            CertificatePem = "cert",
            CaPem = "ca",
            PollIntervalSeconds = 30,
            JitterPercent = 10,
        };
        yield return new PollRequest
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
        yield return new PollResponse
        {
            PollIntervalSeconds = 30,
            JitterPercent = 10,
            RenewCertificate = false,
            Mode = "MonitorOnly",
            SendState = true,
            NetStatsEnabled = true,
            NetStatsBatchIntervalMinutes = 5,
            NetStatsMaxPerBatch = 100,
            NetStatsAgentBufferMb = 8,
            DesiredVersion = 1,
            ClearRules = false,
            AwaitingApproval = false,
            ApprovalLogIntervalMinutes = 15,
            AgentUpdate = new AgentUpdateDto
            {
                RequestId = Guid.Parse("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"),
                Version = "0.14.0",
                Format = "rpm",
                Sha256 = new string('a', 64),
                Size = 10,
                Url = "/api/agent/update/0.14.0/rpm",
                RollbackVersion = "0.13.8",
                RollbackSha256 = new string('b', 64),
                RollbackSize = 9,
                RollbackUrl = "/api/agent/update/0.13.8/rpm",
                AllowNoRollback = false,
                GuardMinutes = 10,
            },
        };
        yield return new RenewRequest { CsrPem = "csr" };
        yield return new RenewResponse { CertificatePem = "cert", CaPem = "ca" };
        yield return new AgentUpdateDto
        {
            RequestId = Guid.Parse("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"),
            Version = "0.14.0",
            Format = "msi",
            Sha256 = new string('c', 64),
            Size = 11,
            Url = "/u",
        };
        yield return new UpdateResultRequest
        {
            RequestId = Guid.Parse("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"),
            FromVersion = "0.13.8",
            ToVersion = "0.14.0",
            Status = "Installed",
            Reason = "NoContact",
            Detail = "лог",
        };
        yield return new AgentStateRequest
        {
            Backend = "nft",
            Firewall = AgentHashBaselines.SampleRules(),
            ListeningPorts = AgentHashBaselines.SamplePorts(),
            CollectedAtUtc = DateTimeOffset.Parse("2026-12-14T01:00:00Z"),
            RulesHash = "aa",
            PortsHash = "bb",
            Interfaces = AgentHashBaselines.SampleIfaces(),
            ContainerPorts = AgentHashBaselines.SampleContainerPorts(),
        };
        yield return AgentHashBaselines.SampleRules();
        yield return AgentHashBaselines.SampleRules().Rules![0];
        yield return AgentHashBaselines.SamplePorts()[0];
        yield return AgentHashBaselines.SampleIfaces()[0];
        yield return AgentHashBaselines.SampleContainerPorts()[0];
        yield return new NetStatsBatchRequest
        {
            Connections =
            [
                new NetConnectionDto
                {
                    Direction = "Inbound",
                    Protocol = "TCP",
                    LocalPort = 22,
                    RemoteAddress = "10.0.0.5",
                    RemotePort = 1,
                    Process = "sshd",
                    ConnCount = 1,
                    FirstSeenUtc = DateTimeOffset.Parse("2026-12-14T01:00:00Z"),
                    LastSeenUtc = DateTimeOffset.Parse("2026-12-14T01:01:00Z"),
                },
            ],
            DroppedKeys = 0,
            CollectorStatus = "работает",
            CollectorStatusReason = "нет",
        };
        yield return new NetConnectionDto
        {
            Direction = "Outbound",
            Protocol = "UDP",
            LocalPort = 53,
            RemoteAddress = "10.0.0.5",
            RemotePort = 53,
            Process = "named",
            ConnCount = 3,
            FirstSeenUtc = DateTimeOffset.Parse("2026-12-14T01:00:00Z"),
            LastSeenUtc = DateTimeOffset.Parse("2026-12-14T01:01:00Z"),
        };
        yield return AgentHashBaselines.SampleDesired();
        yield return AgentHashBaselines.SampleDesired().Rules[0];
        yield return new ApplyResultRequest { Version = 1, Status = "Applied", Error = null, AppliedHash = "h" };
        yield return new ConfirmRequest { Version = 1, Hash = "h" };
        yield return new WindowsFirewallRuleSpec
        {
            Name = "MKFW-1",
            Description = "кириллица",
            Action = "Block",
            Protocol = "TCP",
            LocalPorts = "22",
            RemoteAddresses = "10.0.0.0/8",
        };
        yield return new List<WindowsFirewallRuleSpec>
        {
            new()
            {
                Name = "MKFW-1",
                Description = "d",
                Action = "Allow",
                Protocol = "TCP",
                LocalPorts = "80",
            },
        };
        yield return new WindowsProfileState
        {
            Name = "Public",
            ProfileBit = 4,
            Enabled = true,
            DefaultInbound = "Allow",
            DefaultOutbound = "Allow",
        };
        yield return AppliedRulesStore.FromNft(3, "hash-тест", "table inet mkfw {}");
        yield return new AppliedRulesStore.Transaction
        {
            Version = 3,
            Hash = "h",
            Previous = AppliedRulesStore.FromNft(2, "old", "table"),
            Pending = AppliedRulesStore.FromNft(3, "h", "table2"),
            StartedAtUtc = DateTimeOffset.Parse("2026-12-14T01:00:00Z"),
            Confirmed = false,
        };
        yield return new UpdateState
        {
            RequestId = Guid.Parse("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"),
            FromVersion = "0.13.8",
            ToVersion = "0.14.0",
            Format = "rpm",
            Status = UpdateStatus.Installing,
            StartedAtUtc = DateTimeOffset.Parse("2026-12-14T01:02:03Z"),
            GuardMinutes = 10,
            GuardArmed = true,
            NewPackageSha256 = new string('a', 64),
            Detail = "лог",
        };
        yield return new RulesHashInput
        {
            Rules = AgentHashBaselines.SampleRules().Rules!,
            RawText = "r",
            DetailJson = "{}",
        };
        yield return new PortsInterfacesHashInput
        {
            Ports = AgentHashBaselines.SamplePorts(),
            Interfaces = AgentHashBaselines.SampleIfaces(),
            ContainerPorts = AgentHashBaselines.SampleContainerPorts(),
        };
        yield return new WindowsFirewallDetail
        {
            LocalPolicyModifyState = 0,
            AllowLocalFirewallRules = true,
            GpoBlocksLocalRules = false,
            Profiles = new Dictionary<string, WindowsProfileDetail>
            {
                ["Domain"] = new() { Enabled = true, DefaultInbound = "Allow", DefaultOutbound = "Allow" },
            },
        };
        yield return new Dictionary<string, string?>
        {
            ["backend"] = "nftables",
            ["defaultZone"] = "public",
            ["activeZonesRaw"] = "public",
            ["policies"] = "mkfw",
        };
        yield return new AgentConfigFile
        {
            MkFwAgent = new AgentConfigSection
            {
                ServerUrl = "https://example.local:8444",
                TrustCaPath = "ca.pem",
                DataDir = "data",
                CaFingerprintSha256 = new string('b', 64),
            },
        };
    }
}
