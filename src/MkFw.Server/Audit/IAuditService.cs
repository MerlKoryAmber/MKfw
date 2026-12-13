namespace MkFw.Server.Audit;

public interface IAuditService
{
    Task WriteAsync(
        string actor,
        string action,
        string? target = null,
        string? before = null,
        string? after = null,
        string? sourceIp = null,
        CancellationToken cancellationToken = default);

    Task<AuditQueryResult> QueryAsync(AuditQuery query, CancellationToken cancellationToken = default);

    Task<int> PurgeExpiredAsync(CancellationToken cancellationToken = default);

    Task<IReadOnlyList<string>> ListActorsAsync(CancellationToken cancellationToken = default);
}

public sealed class AuditQuery
{
    public string? Actor { get; init; }

    public string? Action { get; init; }

    /// <summary>Точное совпадение Target (например GUID хоста).</summary>
    public string? Target { get; init; }

    /// <summary>Поиск по имени объекта (хост/политика/группа/пользователь) — подстрока в Target/After.</summary>
    public string? ObjectSearch { get; init; }

    public DateTimeOffset? FromUtc { get; init; }

    public DateTimeOffset? ToUtc { get; init; }

    public int Page { get; init; } = 1;

    public int PageSize { get; init; } = 50;

    /// <summary>Без постраничности — для CSV (верхняя граница).</summary>
    public int? MaxRows { get; init; }
}

public sealed class AuditQueryResult
{
    public required IReadOnlyList<Data.Entities.AuditEntry> Items { get; init; }

    public int TotalCount { get; init; }

    public int Page { get; init; }

    public int PageSize { get; init; }
}
