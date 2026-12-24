using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;

namespace MkFw.Agent;

/// <summary>Сериализация агента через source generation (рефлексия JSON выключена).</summary>
public static class AgentJson
{
    /// <summary>Опрос, enroll, renew, desired, apply-result, confirm, правила Windows, netstats-буфер.</summary>
    public static JsonSerializerOptions Api { get; } = Create(AgentApiJsonContext.Default, writeIndented: false);

    /// <summary>applied-rules / apply-tx / update-state: camelCase с отступами.</summary>
    public static JsonSerializerOptions Store { get; } = Create(AgentApiJsonContext.Default, writeIndented: true);

    /// <summary>POST /api/agent/state и netstats: null не пишутся.</summary>
    public static JsonSerializerOptions State { get; } = new()
    {
        TypeInfoResolver = AgentStateJsonContext.Default,
        PropertyNameCaseInsensitive = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull,
        WriteIndented = false,
    };

    /// <summary>Хеши StableJsonHash / StateHasher.</summary>
    public static JsonSerializerOptions Hash { get; } = new()
    {
        TypeInfoResolver = AgentHashJsonContext.Default,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull,
        WriteIndented = false,
    };

    public static JsonSerializerOptions Detail { get; } = new()
    {
        TypeInfoResolver = AgentDetailJsonContext.Default,
        WriteIndented = false,
    };

    public static JsonSerializerOptions Config { get; } = new()
    {
        TypeInfoResolver = AgentConfigJsonContext.Default,
        WriteIndented = true,
    };

    public static T? DeserializeApi<T>(string json) =>
        JsonSerializer.Deserialize(json, TypeInfo<T>(Api));

    public static T? DeserializeStore<T>(string json) =>
        JsonSerializer.Deserialize(json, TypeInfo<T>(Store));

    public static string SerializeApi<T>(T value) =>
        JsonSerializer.Serialize(value, TypeInfo<T>(Api));

    public static string SerializeStore<T>(T value) =>
        JsonSerializer.Serialize(value, TypeInfo<T>(Store));

    public static string SerializeDetail<T>(T value) =>
        JsonSerializer.Serialize(value, TypeInfo<T>(Detail));

    public static string SerializeConfig(AgentConfigFile value) =>
        JsonSerializer.Serialize(value, AgentConfigJsonContext.Default.AgentConfigFile);

    public static JsonTypeInfo<T> TypeInfo<T>(JsonSerializerOptions options) =>
        (JsonTypeInfo<T>)(options.GetTypeInfo(typeof(T))
                          ?? throw new InvalidOperationException("Нет JSON-контракта для " + typeof(T).FullName));

    public static StringContent JsonContentApi<T>(T value) =>
        new(SerializeApi(value), System.Text.Encoding.UTF8, "application/json");

    public static StringContent JsonContentState<T>(T value) =>
        new(JsonSerializer.Serialize(value, TypeInfo<T>(State)), System.Text.Encoding.UTF8, "application/json");

    public static Task<HttpResponseMessage> PostApiAsync<T>(
        HttpClient http, string url, T body, CancellationToken ct) =>
        http.PostAsync(url, JsonContentApi(body), ct);

    public static Task<HttpResponseMessage> PostStateAsync<T>(
        HttpClient http, string url, T body, CancellationToken ct) =>
        http.PostAsync(url, JsonContentState(body), ct);

    /// <summary>Все типы, которые агент читает или пишет в JSON (для selfcheck и тестов).</summary>
    public static IReadOnlyList<Type> RegisteredTypes { get; } =
    [
        typeof(MkFw.Contracts.Agent.EnrollRequest),
        typeof(MkFw.Contracts.Agent.EnrollResponse),
        typeof(MkFw.Contracts.Agent.PollRequest),
        typeof(MkFw.Contracts.Agent.PollResponse),
        typeof(MkFw.Contracts.Agent.RenewRequest),
        typeof(MkFw.Contracts.Agent.RenewResponse),
        typeof(MkFw.Contracts.Agent.AgentUpdateDto),
        typeof(MkFw.Contracts.Agent.UpdateResultRequest),
        typeof(MkFw.Contracts.Agent.AgentStateRequest),
        typeof(MkFw.Contracts.Agent.FirewallPayload),
        typeof(MkFw.Contracts.Agent.FirewallRuleDto),
        typeof(MkFw.Contracts.Agent.ListeningPortDto),
        typeof(MkFw.Contracts.Agent.HostInterfaceDto),
        typeof(MkFw.Contracts.Agent.ContainerPortMapDto),
        typeof(MkFw.Contracts.Agent.NetStatsBatchRequest),
        typeof(MkFw.Contracts.Agent.NetConnectionDto),
        typeof(MkFw.Contracts.Apply.DesiredStateDto),
        typeof(MkFw.Contracts.Apply.CompiledFirewallRule),
        typeof(MkFw.Contracts.Apply.ApplyResultRequest),
        typeof(MkFw.Contracts.Apply.ConfirmRequest),
        typeof(MkFw.Contracts.Apply.WindowsFirewallRuleSpec),
        typeof(List<MkFw.Contracts.Apply.WindowsFirewallRuleSpec>),
        typeof(MkFw.Contracts.Apply.WindowsProfileState),
        typeof(Apply.AppliedRulesStore.Snapshot),
        typeof(Apply.AppliedRulesStore.Transaction),
        typeof(Update.UpdateState),
        typeof(MkFw.Contracts.Agent.RulesHashInput),
        typeof(MkFw.Contracts.Agent.PortsInterfacesHashInput),
        typeof(WindowsFirewallDetail),
        typeof(Dictionary<string, string?>),
        typeof(AgentConfigFile),
    ];

    private static JsonSerializerOptions Create(JsonSerializerContext context, bool writeIndented) =>
        new()
        {
            TypeInfoResolver = context,
            PropertyNameCaseInsensitive = true,
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
            WriteIndented = writeIndented,
        };
}
