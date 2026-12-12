using MkFw.Contracts.Agent;

namespace MkFw.Agent.Monitoring;

/// <summary>Разбор вывода iptables-save / ip6tables-save.</summary>
public static class IptablesSaveParser
{
    public static FirewallPayload Parse(string text, string backendLabel = "iptables")
    {
        ArgumentNullException.ThrowIfNull(text);
        var rules = new List<FirewallRuleDto>();
        string? table = null;
        foreach (var rawLine in text.Split('\n'))
        {
            var line = rawLine.TrimEnd('\r');
            if (string.IsNullOrWhiteSpace(line) || line.StartsWith("#", StringComparison.Ordinal))
            {
                continue;
            }

            if (line.StartsWith("*", StringComparison.Ordinal))
            {
                table = line[1..].Trim();
                continue;
            }

            if (line.StartsWith(":", StringComparison.Ordinal) || line.StartsWith("COMMIT", StringComparison.Ordinal))
            {
                continue;
            }

            if (!line.StartsWith("-", StringComparison.Ordinal))
            {
                continue;
            }

            var chain = ExtractOption(line, "-A") ?? ExtractOption(line, "-I") ?? "?";
            var proto = ExtractOption(line, "-p");
            var dport = ExtractOption(line, "--dport") ?? ExtractOption(line, "--sport");
            var jump = ExtractOption(line, "-j") ?? "Unknown";
            var action = jump.ToUpperInvariant() switch
            {
                "ACCEPT" => "Allow",
                "DROP" => "Block",
                "REJECT" => "Reject",
                _ => jump,
            };

            rules.Add(new FirewallRuleDto
            {
                Name = $"{backendLabel}:{table}/{chain}",
                Direction = GuessDirection(chain),
                Action = action,
                Enabled = true,
                Protocol = proto?.ToUpperInvariant(),
                LocalPorts = dport,
                ProfileOrZone = table,
                Source = "Local",
                Extra = Truncate(line, 500),
            });
        }

        return new FirewallPayload { RawText = text, Rules = rules };
    }

    private static string GuessDirection(string chain) =>
        chain.Contains("INPUT", StringComparison.OrdinalIgnoreCase) ? "In"
        : chain.Contains("OUTPUT", StringComparison.OrdinalIgnoreCase) ? "Out"
        : chain.Contains("FORWARD", StringComparison.OrdinalIgnoreCase) ? "Forward"
        : "Unknown";

    private static string? ExtractOption(string line, string option)
    {
        var parts = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        for (var i = 0; i < parts.Length - 1; i++)
        {
            if (string.Equals(parts[i], option, StringComparison.Ordinal))
            {
                return parts[i + 1];
            }
        }

        return null;
    }

    private static string Truncate(string value, int max) =>
        value.Length <= max ? value : value[..max];
}
