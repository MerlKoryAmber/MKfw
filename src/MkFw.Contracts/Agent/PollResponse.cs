namespace MkFw.Contracts.Agent;

public sealed class PollResponse
{
    public required int PollIntervalSeconds { get; init; }

    public required int JitterPercent { get; init; }

    public required bool RenewCertificate { get; init; }

    public required string Mode { get; init; }

    /// <summary>Сервер не знает такой rulesHash/portsHash — нужен POST /api/agent/state.</summary>
    public bool SendState { get; init; }

    /// <summary>Эффективно для хоста: общий переключатель ∧ переопределение хоста.</summary>
    public bool NetStatsEnabled { get; init; }

    public int NetStatsBatchIntervalMinutes { get; init; }

    public int NetStatsMaxPerBatch { get; init; }

    public int NetStatsAgentBufferMb { get; init; }
}

