namespace MkFw.Server.Data.Entities;

public sealed class AgentCertificate
{
    public required string Thumbprint { get; set; }

    public Guid HostId { get; set; }

    public Host Host { get; set; } = null!;

    /// <summary>Одна заявка (enroll / pending replacement); renew копирует идентификатор, не создаёт новую строку в «Ожидают».</summary>
    public Guid ApplicationId { get; set; }

    public required string SerialNumber { get; set; }

    public DateTimeOffset NotBeforeUtc { get; set; }

    public DateTimeOffset NotAfterUtc { get; set; }

    public DateTimeOffset IssuedAtUtc { get; set; }

    public DateTimeOffset? RevokedAtUtc { get; set; }

    /// <summary>
    /// Заявка на замену без доказательства владения: старый сертификат жив, этот — только poll до «Принять».
    /// </summary>
    public bool IsPendingReplacement { get; set; }

    /// <summary>Снимок заявки: не пишется в поля хоста до «Принять».</summary>
    public string? RequestedHostname { get; set; }

    public string? RequestedOsFamily { get; set; }

    public string? RequestedOsName { get; set; }

    public string? RequestedOsVersion { get; set; }

    public string? RequestedAgentVersion { get; set; }

    public string? RequestedIpAddresses { get; set; }

    public DateTimeOffset? RequestedAtUtc { get; set; }

    /// <summary>Последний poll этой заявки (не LastSeen хоста).</summary>
    public DateTimeOffset? LastPolledAtUtc { get; set; }

    public Guid? EnrollTokenId { get; set; }

    public EnrollToken? EnrollToken { get; set; }
}
