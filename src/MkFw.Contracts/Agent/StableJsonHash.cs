using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace MkFw.Contracts.Agent;

/// <summary>SHA-256 нормализованного JSON: ключи объектов по алфавиту, массивы как есть (сначала сортируйте снаружи).</summary>
public static class StableJsonHash
{
    internal const string ReflectionJson = "JSON через рефлексию — только сервер; агент (обрезанный) хеширует через StateHasher.";

    private static readonly JsonSerializerOptions SerializeOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull,
        WriteIndented = false,
    };

    [RequiresUnreferencedCode(ReflectionJson)]
    public static string Sha256Hex(object value)
    {
        ArgumentNullException.ThrowIfNull(value);
        var canonical = CanonicalJson(value);
        var bytes = Encoding.UTF8.GetBytes(canonical);
        return Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
    }

    public static string Sha256HexFromJson(string json)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(json);
        var node = JsonNode.Parse(json) ?? throw new InvalidOperationException("Пустой JSON.");
        var canonical = Canonicalize(node).ToJsonString(SerializeOptions);
        var bytes = Encoding.UTF8.GetBytes(canonical);
        return Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
    }

    /// <summary>Канонический JSON уже сериализованного узла (агент сериализует через source-gen).</summary>
    public static string CanonicalJson(JsonNode raw)
    {
        ArgumentNullException.ThrowIfNull(raw);
        return Canonicalize(raw).ToJsonString(SerializeOptions);
    }

    public static string Sha256HexOfCanonical(string canonical)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(canonical);
        var bytes = Encoding.UTF8.GetBytes(canonical);
        return Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
    }

    /// <summary>Канонический JSON элемента (для сортировки правил/портов).</summary>
    [RequiresUnreferencedCode(ReflectionJson)]
    public static string CanonicalJson(object value)
    {
        ArgumentNullException.ThrowIfNull(value);
        var raw = JsonSerializer.SerializeToNode(value, SerializeOptions)
                   ?? throw new InvalidOperationException("Пустой JSON.");
        return Canonicalize(raw).ToJsonString(SerializeOptions);
    }

    private static JsonNode Canonicalize(JsonNode node) =>
        node switch
        {
            JsonObject obj => CanonicalizeObject(obj),
            JsonArray arr => new JsonArray(arr.Select(x => x is null ? null : Canonicalize(x)).ToArray()),
            _ => node.DeepClone(),
        };

    private static JsonObject CanonicalizeObject(JsonObject obj)
    {
        var result = new JsonObject();
        foreach (var kv in obj.OrderBy(x => x.Key, StringComparer.Ordinal))
        {
            result[kv.Key] = kv.Value is null ? null : Canonicalize(kv.Value);
        }

        return result;
    }
}
