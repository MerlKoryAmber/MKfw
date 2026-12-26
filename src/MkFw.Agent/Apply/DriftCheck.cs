using System.Security.Cryptography;
using System.Text;
using MkFw.Contracts.Agent;

namespace MkFw.Agent.Apply;

/// <summary>Сверка стоящих правил с подтверждённым набором (ADR-0009).</summary>
public sealed record DriftCheck(string State, long Version)
{
    public IReadOnlyList<FirewallRuleDto> Missing { get; init; } = [];

    public IReadOnlyList<FirewallRuleDto> Extra { get; init; } = [];

    /// <summary>Что отличается, кроме самих правил.</summary>
    public string? Note { get; init; }

    public string? Error { get; init; }

    /// <summary>Отпечаток отличий: одинаковое расхождение — одинаковый.</summary>
    public string Fingerprint { get; init; } = string.Empty;

    public static string Hash(IEnumerable<string> parts) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(string.Join('\n', parts))).AsSpan(0, 8));
}
