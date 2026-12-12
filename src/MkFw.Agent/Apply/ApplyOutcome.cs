namespace MkFw.Agent.Apply;

/// <summary>Итог применения / снятия / отката (общий для Linux и Windows).</summary>
public sealed record ApplyOutcome(string Status, string? ErrorRu, long Version = 0);
