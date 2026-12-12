namespace MkFw.Contracts.Apply;

/// <summary>Спецификация правила Windows Firewall (группа MKFW).</summary>
public sealed class WindowsFirewallRuleSpec
{
    public const string GroupName = "MKFW";

    /// <summary>Лимит адресов/диапазонов в одном правиле Windows.</summary>
    public const int MaxAddressesPerRule = 1000;

    public required string Name { get; init; }

    public string Grouping { get; init; } = GroupName;

    public required string Description { get; init; }

    /// <summary>Block / Allow</summary>
    public required string Action { get; init; }

    /// <summary>In</summary>
    public string Direction { get; init; } = "In";

    /// <summary>TCP / UDP / ICMPv4 / ICMPv6 / Any</summary>
    public required string Protocol { get; init; }

    /// <summary>Локальные порты (диапазоны через запятую); пусто — без портов (ICMP).</summary>
    public string? LocalPorts { get; init; }

    /// <summary>Удалённые адреса через запятую (* — любой).</summary>
    public string? RemoteAddresses { get; init; }

    /// <summary>Все профили (Domain|Private|Public).</summary>
    public int Profiles { get; init; } = unchecked((int)0x7FFFFFFF);

    public bool Enabled { get; init; } = true;
}

/// <summary>Состояние профиля Windows Firewall для отката «прозрачного» включения.</summary>
public sealed class WindowsProfileState
{
    /// <summary>Domain / Private / Public</summary>
    public required string Name { get; set; }

    public int ProfileBit { get; set; }

    public bool Enabled { get; set; }

    /// <summary>Allow / Block</summary>
    public string DefaultInbound { get; set; } = "Allow";

    /// <summary>Allow / Block</summary>
    public string DefaultOutbound { get; set; } = "Allow";
}

/// <summary>Контекст построения набора Windows: профили и нужны ли allow-правила.</summary>
public sealed class WindowsBuildContext
{
    /// <summary>
    /// true — хотя бы один профиль уже с DefaultInbound=Block:
    /// тогда разрешения MK FW создаются как Allow (иначе не подействуют).
    /// </summary>
    public bool AnyProfileDefaultInboundBlock { get; init; }

    /// <summary>IP сервера управления (вырезаются из запретов).</summary>
    public IReadOnlyList<string> ServerAddresses { get; init; } = [];
}
