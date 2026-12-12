using System.Text.RegularExpressions;

namespace MkFw.Contracts.Agent;

/// <summary>
/// Адрес канала агентов: DNS / IPv4 / [IPv6] и необязательный порт (без схемы).
/// Используется в командах панели и в <c>mkfw-agent configure</c>.
/// </summary>
public static partial class AgentServerAddress
{
    public static string Validate(string? hostPort)
    {
        var value = (hostPort ?? string.Empty).Trim();
        if (!AddressRegex().IsMatch(value))
        {
            throw new ArgumentException(
                "Адрес сервера для агентов: имя хоста, IPv4 или [IPv6] и необязательный порт (например mkfw.example.lan:8444).");
        }

        return value;
    }

    public static bool IsValid(string? hostPort) =>
        AddressRegex().IsMatch((hostPort ?? string.Empty).Trim());

    [GeneratedRegex(@"^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*|\[[0-9A-Fa-f:.]+\])(?::[0-9]{1,5})?$")]
    private static partial Regex AddressRegex();
}
