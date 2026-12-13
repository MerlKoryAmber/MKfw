namespace MkFw.Contracts.Agent;

/// <summary>Поручение агенту обновиться (необязательное поле PollResponse).</summary>
public sealed class AgentUpdateDto
{
    public required Guid RequestId { get; init; }

    public required string Version { get; init; }

    /// <summary>msi | rpm | deb</summary>
    public required string Format { get; init; }

    public required string Sha256 { get; init; }

    public required long Size { get; init; }

    public required string Url { get; init; }

    public string? RollbackVersion { get; init; }

    public string? RollbackSha256 { get; init; }

    public long? RollbackSize { get; init; }

    public string? RollbackUrl { get; init; }

    /// <summary>true — обновлять даже без пакета отката (кнопка «Обновить без отката»).</summary>
    public bool AllowNoRollback { get; init; }

    /// <summary>
    /// Через сколько минут сторож откатит агента, если новая версия не отметилась успехом
    /// (настройка сервера agent.update_guard_minutes). null — агент берёт значение по умолчанию (10).
    /// </summary>
    public int? GuardMinutes { get; init; }
}
