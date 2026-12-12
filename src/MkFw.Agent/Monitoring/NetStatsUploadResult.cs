namespace MkFw.Agent.Monitoring;

public enum NetStatsUploadResult
{
    Success,
    /// <summary>5xx / 408 / 429 — оставить в буфере.</summary>
    RetryLater,
    /// <summary>прочий 4xx — выбросить пачку.</summary>
    Discard,
}
