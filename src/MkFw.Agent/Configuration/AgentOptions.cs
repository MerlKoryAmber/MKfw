namespace MkFw.Agent.Configuration;

public sealed class AgentOptions
{
    public const string SectionName = "MkFwAgent";

    /// <summary>Базовый URL канала агентов (порт 8444). Пусто — без адресов лабы.</summary>
    public string ServerUrl { get; set; } = string.Empty;

    /// <summary>Путь к PEM CA сервера (опционально).</summary>
    public string? TrustCaPath { get; set; }

    /// <summary>
    /// [RULE-EXCEPTION: этап 0] уберётся на этапе 1 (enroll + CA).
    /// Разрешает принять сертификат сервера без TrustCaPath.
    /// </summary>
    public bool AllowUntrustedServerForStage0 { get; set; }
}
