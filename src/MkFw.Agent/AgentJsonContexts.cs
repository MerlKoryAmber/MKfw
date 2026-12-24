using System.Text.Json.Serialization;
using MkFw.Agent.Apply;
using MkFw.Agent.Update;
using MkFw.Contracts.Agent;
using MkFw.Contracts.Apply;

namespace MkFw.Agent;

/// <summary>API и хранилища: camelCase, регистр имён не важен, null пишутся.</summary>
[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    PropertyNameCaseInsensitive = true,
    DefaultIgnoreCondition = JsonIgnoreCondition.Never,
    WriteIndented = false)]
[JsonSerializable(typeof(EnrollRequest))]
[JsonSerializable(typeof(EnrollResponse))]
[JsonSerializable(typeof(PollRequest))]
[JsonSerializable(typeof(PollResponse))]
[JsonSerializable(typeof(RenewRequest))]
[JsonSerializable(typeof(RenewResponse))]
[JsonSerializable(typeof(AgentUpdateDto))]
[JsonSerializable(typeof(UpdateResultRequest))]
[JsonSerializable(typeof(AgentStateRequest))]
[JsonSerializable(typeof(FirewallPayload))]
[JsonSerializable(typeof(FirewallRuleDto))]
[JsonSerializable(typeof(ListeningPortDto))]
[JsonSerializable(typeof(HostInterfaceDto))]
[JsonSerializable(typeof(ContainerPortMapDto))]
[JsonSerializable(typeof(NetStatsBatchRequest))]
[JsonSerializable(typeof(NetConnectionDto))]
[JsonSerializable(typeof(DesiredStateDto))]
[JsonSerializable(typeof(CompiledFirewallRule))]
[JsonSerializable(typeof(ApplyResultRequest))]
[JsonSerializable(typeof(ConfirmRequest))]
[JsonSerializable(typeof(WindowsFirewallRuleSpec))]
[JsonSerializable(typeof(List<WindowsFirewallRuleSpec>))]
[JsonSerializable(typeof(IReadOnlyList<WindowsFirewallRuleSpec>))]
[JsonSerializable(typeof(IList<WindowsFirewallRuleSpec>))]
[JsonSerializable(typeof(WindowsProfileState))]
[JsonSerializable(typeof(List<WindowsProfileState>))]
[JsonSerializable(typeof(AppliedRulesStore.Snapshot))]
[JsonSerializable(typeof(AppliedRulesStore.Transaction))]
[JsonSerializable(typeof(UpdateState))]
[JsonSerializable(typeof(IReadOnlyList<FirewallRuleDto>))]
[JsonSerializable(typeof(IReadOnlyList<ListeningPortDto>))]
[JsonSerializable(typeof(IReadOnlyList<HostInterfaceDto>))]
[JsonSerializable(typeof(IReadOnlyList<ContainerPortMapDto>))]
[JsonSerializable(typeof(IReadOnlyList<NetConnectionDto>))]
[JsonSerializable(typeof(IReadOnlyList<CompiledFirewallRule>))]
[JsonSerializable(typeof(List<FirewallRuleDto>))]
[JsonSerializable(typeof(List<ListeningPortDto>))]
[JsonSerializable(typeof(string[]))]
internal partial class AgentApiJsonContext : JsonSerializerContext;

/// <summary>Снимок state: camelCase, null не пишутся (как прежний MonitoringRuntime).</summary>
[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    PropertyNameCaseInsensitive = true,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    WriteIndented = false)]
[JsonSerializable(typeof(AgentStateRequest))]
[JsonSerializable(typeof(FirewallPayload))]
[JsonSerializable(typeof(FirewallRuleDto))]
[JsonSerializable(typeof(ListeningPortDto))]
[JsonSerializable(typeof(HostInterfaceDto))]
[JsonSerializable(typeof(ContainerPortMapDto))]
[JsonSerializable(typeof(NetStatsBatchRequest))]
[JsonSerializable(typeof(NetConnectionDto))]
internal partial class AgentStateJsonContext : JsonSerializerContext;

/// <summary>Хеши: camelCase, null не пишутся.</summary>
[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    WriteIndented = false)]
[JsonSerializable(typeof(FirewallRuleDto))]
[JsonSerializable(typeof(ListeningPortDto))]
[JsonSerializable(typeof(HostInterfaceDto))]
[JsonSerializable(typeof(ContainerPortMapDto))]
[JsonSerializable(typeof(List<FirewallRuleDto>))]
[JsonSerializable(typeof(List<ListeningPortDto>))]
[JsonSerializable(typeof(IReadOnlyList<FirewallRuleDto>))]
[JsonSerializable(typeof(IReadOnlyList<ListeningPortDto>))]
[JsonSerializable(typeof(IReadOnlyList<HostInterfaceDto>))]
[JsonSerializable(typeof(IReadOnlyList<ContainerPortMapDto>))]
[JsonSerializable(typeof(RulesHashInput))]
[JsonSerializable(typeof(PortsInterfacesHashInput))]
[JsonSerializable(typeof(DesiredStateDto))]
[JsonSerializable(typeof(CompiledFirewallRule))]
[JsonSerializable(typeof(List<CompiledFirewallRule>))]
internal partial class AgentHashJsonContext : JsonSerializerContext;

/// <summary>DetailJson снимка: имена как в прежних Dictionary/anonymous (ключи заданы явно).</summary>
[JsonSourceGenerationOptions(
    DefaultIgnoreCondition = JsonIgnoreCondition.Never,
    WriteIndented = false)]
[JsonSerializable(typeof(WindowsFirewallDetail))]
[JsonSerializable(typeof(WindowsProfileDetail))]
[JsonSerializable(typeof(Dictionary<string, WindowsProfileDetail>))]
[JsonSerializable(typeof(Dictionary<string, string?>))]
internal partial class AgentDetailJsonContext : JsonSerializerContext;

/// <summary>agent.json: ключи PascalCase, отступы.</summary>
[JsonSourceGenerationOptions(
    DefaultIgnoreCondition = JsonIgnoreCondition.Never,
    WriteIndented = true)]
[JsonSerializable(typeof(AgentConfigFile))]
[JsonSerializable(typeof(AgentConfigSection))]
internal partial class AgentConfigJsonContext : JsonSerializerContext;
