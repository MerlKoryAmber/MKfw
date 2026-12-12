namespace MkFw.Agent.Configuration;

public sealed class AgentOptions
{
    public const string SectionName = "MkFwAgent";

    /// <summary>Базовый URL канала агентов (порт 8444). Пусто — без адресов лабы.</summary>
    public string ServerUrl { get; set; } = string.Empty;

    /// <summary>Путь к PEM CA сервера.</summary>
    public string? TrustCaPath { get; set; }

    /// <summary>Каталог данных (ключ, сертификат, токен, статус).</summary>
    public string DataDir { get; set; } = string.Empty;

    /// <summary>Ожидаемый SHA-256 (hex) байтов файла CA; пусто — не сверять.</summary>
    public string? CaFingerprintSha256 { get; set; }
}
