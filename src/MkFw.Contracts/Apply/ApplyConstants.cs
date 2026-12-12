namespace MkFw.Contracts.Apply;

/// <summary>Константы применения и вшитой защиты (не настройки).</summary>
public static class ApplyConstants
{
    /// <summary>Макрос «своя подсеть» в RemoteAddresses правила хоста.</summary>
    public const string OwnSubnetMacro = "@own-subnet";

    public const int PriorityServer = -32768;
    public const int PriorityManagement = -32000;
    public const int PriorityHostRuleMin = -1000;
    public const int PriorityHostRuleMax = -100;
    public const int PriorityInboundDefault = -50;

    public const int DefaultAgentPort = 8444;

    /// <summary>Имя policy исходящих — зарезервировано; в этапе 3 не создаётся.</summary>
    public const string MkFwPolicyName = "mkfw-egress";

    /// <summary>Policy forward для портов контейнеров (DNAT) — этап 3 раунд 3.</summary>
    public const string MkFwForwardPolicyName = "mkfw-forward";

    public const string MkFwRuleMarker = "mkfw";
}
