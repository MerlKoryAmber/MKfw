namespace MkFw.Server.Data.Entities;

/// <summary>При расхождении правил на хосте с подтверждённым набором (ADR-0009).</summary>
public enum DriftAction
{
    /// <summary>Только отметить в панели.</summary>
    Mark,

    /// <summary>Возвращать сразу.</summary>
    Restore,
}

/// <summary>То же, пока связи с сервером нет.</summary>
public enum DriftOfflineAction
{
    /// <summary>Как при связи.</summary>
    Same,
    Mark,
    Restore,
}

/// <summary>Последнее, что агент сообщил о своих правилах.</summary>
public enum DriftState
{
    /// <summary>Агент не сообщал.</summary>
    None,
    Ok,
    Drift,

    /// <summary>Подтверждённого набора на хосте нет, хотя он применялся.</summary>
    NoSet,

    /// <summary>Агент не смог проверить.</summary>
    Error,
}
