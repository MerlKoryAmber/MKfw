using MkFw.Contracts.Apply;
using MkFw.Server.Data.Entities;

namespace MkFw.Server.Agents.Apply;

public enum SummaryPeriod
{
    Hours24 = 1,
    Days7 = 7,
    Days30 = 30,
}

public sealed class ConnectionSummary
{
    public required SummaryPeriod Period { get; init; }

    public required DateTimeOffset FromUtc { get; init; }

    public required IReadOnlyList<InboundSummaryRow> Inbound { get; init; }

    public required IReadOnlyList<OutboundSummaryRow> Outbound { get; init; }

    public required InboundDefault EffectiveInbound { get; init; }

    public required string InboundSourceRu { get; init; }
}

public sealed class InboundSummaryRow
{
    public required string Key { get; init; }

    public required string Protocol { get; init; }

    public required int LocalPort { get; init; }

    public required string SourcesDisplay { get; init; }

    public required IReadOnlyList<string> SourceKeys { get; init; }

    public required long ConnCount { get; init; }

    public required DateTimeOffset LastSeenUtc { get; init; }

    public required string ProcessHint { get; init; }

    public required CoverageMark Mark { get; init; }

    public string MarkRu => Mark switch
    {
        CoverageMark.Covered => "уже покрыто правилом",
        CoverageMark.WillClose => "будет закрыто",
        _ => "—",
    };
}

public sealed class OutboundSummaryRow
{
    public required string Key { get; init; }

    public required string Protocol { get; init; }

    public required string RemoteDisplay { get; init; }

    public required int RemotePort { get; init; }

    public required long ConnCount { get; init; }

    public required DateTimeOffset LastSeenUtc { get; init; }

    public required string ProcessHint { get; init; }

    public string MarkRu => "исходящие — следующий этап";
}

public static class SummaryPeriodExt
{
    public static TimeSpan ToTimeSpan(this SummaryPeriod p) => p switch
    {
        SummaryPeriod.Days7 => TimeSpan.FromDays(7),
        SummaryPeriod.Days30 => TimeSpan.FromDays(30),
        _ => TimeSpan.FromHours(24),
    };

    public static string LabelRu(this SummaryPeriod p) => p switch
    {
        SummaryPeriod.Days7 => "7 дней",
        SummaryPeriod.Days30 => "30 дней",
        _ => "24 часа",
    };
}
