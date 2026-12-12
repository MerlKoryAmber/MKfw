namespace MkFw.Agent.Monitoring;

/// <summary>Белый список D-Bus-методов чтения firewalld (только get*/Properties.Get).</summary>
public static class FirewalldReadMethods
{
    public const string Destination = "org.fedoraproject.FirewallD1";
    public const string ObjectPath = "/org/fedoraproject/FirewallD1";

    public const string IfaceMain = "org.fedoraproject.FirewallD1";
    public const string IfaceZone = "org.fedoraproject.FirewallD1.zone";
    public const string IfacePolicy = "org.fedoraproject.FirewallD1.policy";
    public const string IfaceDirect = "org.fedoraproject.FirewallD1.direct";
    public const string IfaceProps = "org.freedesktop.DBus.Properties";

    /// <summary>Разрешённые member'ы для чтения конфигурации.</summary>
    public static readonly IReadOnlyList<string> AllowedMembers =
    [
        "getDefaultZone",
        "getActiveZones",
        "getZoneSettings2",
        "getPolicies",
        "getPolicySettings",
        "getAllRules",
        "Get", // Properties.Get — backend
    ];

    public static bool IsAllowed(string? iface, string? member)
    {
        if (string.IsNullOrWhiteSpace(member))
        {
            return false;
        }

        if (!AllowedMembers.Contains(member, StringComparer.Ordinal))
        {
            return false;
        }

        return member switch
        {
            "getDefaultZone" => iface == IfaceMain,
            "Get" => iface == IfaceProps,
            "getActiveZones" or "getZoneSettings2" => iface == IfaceZone,
            "getPolicies" or "getPolicySettings" => iface == IfacePolicy,
            "getAllRules" => iface == IfaceDirect,
            _ => false,
        };
    }
}
