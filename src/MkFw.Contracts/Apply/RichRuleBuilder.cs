using System.Globalization;
using System.Text;

namespace MkFw.Contracts.Apply;

public static class RichRuleBuilder
{
    public static string Build(
        int priority,
        RuleDirection direction,
        RuleAction action,
        RuleProtocol protocol,
        string? port,
        string? remoteAddress,
        bool ipv6 = false)
    {
        var sb = new StringBuilder();
        sb.Append(CultureInfo.InvariantCulture, $"rule priority=\"{priority}\" family=\"{(ipv6 ? "ipv6" : "ipv4")}\"");

        // Вход: source = удалённый; выход (policy): destination = удалённый.
        if (!string.IsNullOrWhiteSpace(remoteAddress))
        {
            var key = direction == RuleDirection.Out ? "destination" : "source";
            sb.Append(CultureInfo.InvariantCulture, $" {key} address=\"{remoteAddress}\"");
        }

        switch (protocol)
        {
            case RuleProtocol.Tcp:
            case RuleProtocol.Udp:
                var proto = protocol == RuleProtocol.Tcp ? "tcp" : "udp";
                if (!string.IsNullOrWhiteSpace(port))
                {
                    sb.Append(CultureInfo.InvariantCulture, $" port port=\"{port}\" protocol=\"{proto}\"");
                }
                else
                {
                    sb.Append(CultureInfo.InvariantCulture, $" protocol value=\"{proto}\"");
                }

                break;
            case RuleProtocol.Icmp:
                sb.Append(ipv6 ? " protocol value=\"ipv6-icmp\"" : " protocol value=\"icmp\"");
                break;
            case RuleProtocol.Any:
                break;
        }

        sb.Append(action == RuleAction.Allow ? " accept" : " drop");
        return sb.ToString();
    }

    /// <summary>Свои правила всегда с priority в нашем диапазоне.</summary>
    public static bool IsMkFwRichRule(string? richRuleText)
    {
        if (string.IsNullOrWhiteSpace(richRuleText))
        {
            return false;
        }

        return richRuleText.Contains($"priority=\"{ApplyConstants.PriorityServer}\"", StringComparison.Ordinal)
               || richRuleText.Contains($"priority=\"{ApplyConstants.PriorityManagement}\"", StringComparison.Ordinal)
               || richRuleText.Contains($"priority=\"{ApplyConstants.PriorityInboundDefault}\"", StringComparison.Ordinal)
               || ContainsHostPriority(richRuleText);
    }

    private static bool ContainsHostPriority(string text)
    {
        // -1000 … -100
        for (var p = ApplyConstants.PriorityHostRuleMin; p <= ApplyConstants.PriorityHostRuleMax; p++)
        {
            if (text.Contains($"priority=\"{p}\"", StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }
}
