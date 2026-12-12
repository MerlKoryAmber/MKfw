namespace MkFw.Contracts.Agent;

/// <summary>Снимок правил и портов с хоста (POST /api/agent/state).</summary>
public sealed class AgentStateRequest
{
    public required string Backend { get; init; }

    public required FirewallPayload Firewall { get; init; }

    public required IReadOnlyList<ListeningPortDto> ListeningPorts { get; init; }

    public required DateTimeOffset CollectedAtUtc { get; init; }

    /// <summary>SHA-256 hex нормализованных правил (агент считает сам для сверки).</summary>
    public string? RulesHash { get; init; }

    /// <summary>SHA-256 hex нормализованных портов.</summary>
    public string? PortsHash { get; init; }

    /// <summary>Адреса интерфейсов (для «своей подсети»); мосты контейнеров агент не шлёт.</summary>
    public IReadOnlyList<HostInterfaceDto>? Interfaces { get; init; }

    /// <summary>DNAT портов контейнеров (хост→контейнер) для предпросмотра mkfw-forward.</summary>
    public IReadOnlyList<ContainerPortMapDto>? ContainerPorts { get; init; }
}

/// <summary>Опубликованный порт контейнера (из DNAT nft).</summary>
public sealed class ContainerPortMapDto
{
    public required string Protocol { get; init; }

    public int HostPort { get; init; }

    public required string ContainerAddress { get; init; }

    public int ContainerPort { get; init; }
}

public sealed class FirewallPayload
{
    /// <summary>Нормализованные правила для таблицы панели; пусто при сыром бэкенде.</summary>
    public IReadOnlyList<FirewallRuleDto>? Rules { get; init; }

    /// <summary>Исходный текст (nft/iptables/ufw), если нормализация неполная.</summary>
    public string? RawText { get; init; }

    /// <summary>Доп. сведения (зоны firewalld, профили Windows и т.п.).</summary>
    public string? DetailJson { get; init; }
}

public sealed class FirewallRuleDto
{
    public string? Name { get; init; }

    public string? Group { get; init; }

    /// <summary>In / Out / Forward / Both / Unknown</summary>
    public required string Direction { get; init; }

    /// <summary>Allow / Block / Reject / Unknown</summary>
    public required string Action { get; init; }

    public bool Enabled { get; init; } = true;

    public string? Protocol { get; init; }

    public string? LocalPorts { get; init; }

    public string? RemotePorts { get; init; }

    public string? LocalAddresses { get; init; }

    public string? RemoteAddresses { get; init; }

    public string? Application { get; init; }

    public string? Service { get; init; }

    /// <summary>Package Family Name / LocalAppPackageId (UWP/Store); иначе null.</summary>
    public string? Package { get; init; }

    /// <summary>Профиль Windows или зона Linux.</summary>
    public string? ProfileOrZone { get; init; }

    /// <summary>Local / Gpo / Other / Unknown</summary>
    public string? Source { get; init; }

    public string? Extra { get; init; }
}

public sealed class ListeningPortDto
{
    public required string Protocol { get; init; }

    public required string Address { get; init; }

    public required int Port { get; init; }

    public string? ProcessName { get; init; }

    public string? ProcessPath { get; init; }

    public string? Service { get; init; }

    public int? Pid { get; init; }
}

/// <summary>Пачка агрегированных связей (POST /api/agent/netstats).</summary>
public sealed class NetStatsBatchRequest
{
    public required IReadOnlyList<NetConnectionDto> Connections { get; init; }

    public int DroppedKeys { get; init; }

    /// <summary>работает / недоступно</summary>
    public string? CollectorStatus { get; init; }

    public string? CollectorStatusReason { get; init; }
}

public sealed class NetConnectionDto
{
    /// <summary>Inbound / Outbound</summary>
    public required string Direction { get; init; }

    /// <summary>TCP / UDP / ICMP / Other</summary>
    public required string Protocol { get; init; }

    public int? LocalPort { get; init; }

    public string? RemoteAddress { get; init; }

    public int? RemotePort { get; init; }

    public string? Process { get; init; }

    public long ConnCount { get; init; }

    public DateTimeOffset FirstSeenUtc { get; init; }

    public DateTimeOffset LastSeenUtc { get; init; }
}
