namespace MkFw.Contracts.Agent;

/// <summary>Что делать агенту при расхождении (ADR-0009); без связи допустимо ещё «как при связи».</summary>
public static class DriftActions
{
    public const string Mark = "Mark";
    public const string Restore = "Restore";
    public const string Same = "Same";
}

/// <summary>Итог сверки стоящих правил с подтверждённым набором.</summary>
public static class DriftStates
{
    public const string Ok = "Ok";
    public const string Drift = "Drift";

    /// <summary>Подтверждённого набора у агента нет (например, агента переустановили).</summary>
    public const string NoSet = "NoSet";

    /// <summary>Проверить не удалось.</summary>
    public const string Error = "Error";
}

public static class DriftEventKinds
{
    /// <summary>Правила сняты или изменены мимо панели.</summary>
    public const string Removed = "Removed";

    /// <summary>Агент вернул набор.</summary>
    public const string Restored = "Restored";

    public const string RestoreFailed = "RestoreFailed";

    /// <summary>Правила снова на месте без участия агента.</summary>
    public const string Resolved = "Resolved";
}

/// <summary>Событие на хосте; повторы одного и того же свёрнуты в <see cref="Count"/>.</summary>
public sealed class DriftEventDto
{
    public required string Kind { get; init; }

    public required DateTimeOffset FirstAtUtc { get; init; }

    public required DateTimeOffset LastAtUtc { get; init; }

    public int Count { get; set; } = 1;

    /// <summary>Случилось, когда связи с сервером не было.</summary>
    public bool Offline { get; init; }

    public int Missing { get; init; }

    public int Extra { get; init; }

    public string? Detail { get; init; }
}

/// <summary>POST /api/agent/drift: состояние правил MK FW на хосте и накопленные события.</summary>
/// <remarks>Поля с умолчаниями — set, а не init: генератор JSON умолчания init теряет.</remarks>
public sealed class DriftReportRequest
{
    /// <summary>Сколько правил каждого списка передаётся; остальные — только числом.</summary>
    public const int MaxRules = 100;

    public const int MaxEvents = 200;

    /// <summary>Версия набора, с которым сверяли; 0 — набора нет.</summary>
    public required long Version { get; init; }

    public required string State { get; init; }

    public DateTimeOffset? SinceUtc { get; init; }

    public IReadOnlyList<FirewallRuleDto> Missing { get; set; } = [];

    public int MissingCount { get; init; }

    public IReadOnlyList<FirewallRuleDto> Extra { get; set; } = [];

    public int ExtraCount { get; init; }

    public string? Note { get; init; }

    public string? Error { get; init; }

    /// <summary>Выполненное поручение «Вернуть».</summary>
    public Guid? RestoreRequestId { get; init; }

    public IReadOnlyList<DriftEventDto> Events { get; set; } = [];
}
