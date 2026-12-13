namespace MkFw.Contracts.Agent;

/// <summary>Отчёт агента о ходе/итоге самообновления (POST /api/agent/update-result).</summary>
public sealed class UpdateResultRequest
{
    public required Guid RequestId { get; init; }

    public required string FromVersion { get; init; }

    public required string ToVersion { get; init; }

    /// <summary>Started | Installed | RolledBack | Failed</summary>
    public required string Status { get; init; }

    /// <summary>Код причины (NoRollbackPackage, DownloadFailed, …); для UI сервер переводит.</summary>
    public string? Reason { get; init; }

    /// <summary>Хвост лога установщика, ≤ 2 КБ, без секретов.</summary>
    public string? Detail { get; init; }
}
