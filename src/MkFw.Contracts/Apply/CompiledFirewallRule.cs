namespace MkFw.Contracts.Apply;

/// <summary>Скомпилированное структурированное правило (агент строит nft).</summary>
public sealed class CompiledFirewallRule
{
    /// <summary>server / management / host / inbound-default</summary>
    public required string Kind { get; init; }

    public int Priority { get; init; }

    public required string Direction { get; init; }

    public required string Action { get; init; }

    public required string Protocol { get; init; }

    /// <summary>Один порт или диапазон; пусто — без порта.</summary>
    public string? Port { get; init; }

    /// <summary>Один CIDR/IP; пусто — любой; для входящих — source.</summary>
    public string? RemoteAddress { get; init; }

    public string? Comment { get; init; }

    /// <summary>ipv4 / ipv6</summary>
    public required string Family { get; init; }

    /// <summary>Устарело (rich rules этапа 3 r1–4); новые наборы не заполняют.</summary>
    public string? RichRule { get; init; }

    /// <summary>true — исходящее (этап 3 отклоняет).</summary>
    public bool UseEgressPolicy { get; init; }
}

public sealed class DesiredStateDto
{
    /// <summary>2 = структурированные правила → nft на агенте (ADR-0005).</summary>
    public int SchemaVersion { get; set; } = 2;

    public long Version { get; init; }

    public required string Hash { get; init; }

    public int ConfirmWindowSeconds { get; init; }

    public required IReadOnlyList<CompiledFirewallRule> Rules { get; init; }
}

public sealed class ApplyResultRequest
{
    public long Version { get; init; }

    public required string Status { get; init; }

    public string? Error { get; init; }

    public string? AppliedHash { get; init; }
}

public sealed class ConfirmRequest
{
    public long Version { get; init; }

    public required string Hash { get; init; }
}

public sealed class HostRuleDraft
{
    /// <summary>Место в списке, сверху вниз. Меньше нуля — не задано: новое правило в конец, при правке номер прежний.</summary>
    public int Order { get; init; } = -1;

    public RuleDirection Direction { get; init; }

    public RuleAction Action { get; init; }

    public RuleProtocol Protocol { get; init; }

    public string? Ports { get; init; }

    /// <summary>CIDR/IP через запятую или макрос <see cref="ApplyConstants.OwnSubnetMacro"/>.</summary>
    public string? RemoteAddresses { get; init; }

    /// <summary>Объект-сервис; взаимоисключающ с Ports/Protocol вручную при развёртке.</summary>
    public Guid? ServiceObjectId { get; init; }

    /// <summary>Объект-адреса; взаимоисключающ с RemoteAddresses вручную при развёртке.</summary>
    public Guid? AddressObjectId { get; init; }

    public string? Comment { get; init; }

    public bool Enabled { get; set; } = true;

    /// <summary>Источник для предпросмотра (политика/карточка); компилятор не использует.</summary>
    public string? SourceLabelRu { get; init; }
}

public sealed class CompileInput
{
    public InboundDefaultKind InboundDefault { get; init; }

    public required IReadOnlyList<HostRuleDraft> HostRules { get; init; }

    /// <summary>Подсети адресов управления; пусто — management ports открыты отовсюду.</summary>
    public required IReadOnlyList<string> ManagementAddresses { get; init; }

    public required IReadOnlyList<string> ManagementPorts { get; init; }

    /// <summary>Подсети интерфейсов хоста (без мостов контейнеров) для макроса «своя подсеть».</summary>
    public required IReadOnlyList<string> OwnSubnets { get; init; }
}

public sealed class CompileResult
{
    public bool Ok { get; init; }

    public string? ErrorRu { get; init; }

    public IReadOnlyList<CompiledFirewallRule> Rules { get; init; } = [];

    public string Hash { get; init; } = string.Empty;

    public static CompileResult Fail(string errorRu) => new() { Ok = false, ErrorRu = errorRu };

    public static CompileResult Success(IReadOnlyList<CompiledFirewallRule> rules, string hash) =>
        new() { Ok = true, Rules = rules, Hash = hash };
}
