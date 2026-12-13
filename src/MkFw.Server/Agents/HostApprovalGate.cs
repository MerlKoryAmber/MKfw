using MkFw.Server.Data.Entities;

namespace MkFw.Server.Agents;

public static class HostApprovalGate
{
    public const string AwaitingApprovalCode = "awaiting_approval";
    public const string PendingReplacementItemKey = "mkfw.pendingReplacement";

    public static bool ParticipatesInOperations(Data.Entities.Host host) =>
        host.ApprovalState == ApprovalState.Approved && !host.IsRevoked;

    public static bool IsPendingQueue(Data.Entities.Host host) =>
        (host.ApprovalState == ApprovalState.Pending && !host.IsRevoked)
        || host.Certificates.Any(c => c.RevokedAtUtc is null && c.IsPendingReplacement);

    public static void EnsureApprovedForAgentOps(Data.Entities.Host host, bool pendingReplacement = false)
    {
        if (host.IsRevoked && !pendingReplacement)
        {
            throw new AgentProtocolException("Хост отозван или не найден.")
            {
                StatusCode = StatusCodes.Status403Forbidden,
            };
        }

        if (pendingReplacement || host.ApprovalState != ApprovalState.Approved)
        {
            throw new AgentProtocolException("Ожидает подтверждения администратора в панели.")
            {
                StatusCode = StatusCodes.Status403Forbidden,
                ErrorCode = AwaitingApprovalCode,
            };
        }
    }

    public static void EnsureApprovedForPanelOps(Data.Entities.Host host)
    {
        if (host.ApprovalState != ApprovalState.Approved || host.IsRevoked)
        {
            throw new InvalidOperationException("Сначала подтвердите хост в списке ожидающих.");
        }
    }
}
