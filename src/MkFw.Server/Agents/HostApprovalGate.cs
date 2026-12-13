using MkFw.Server.Data.Entities;

namespace MkFw.Server.Agents;

public static class HostApprovalGate
{
    public const string AwaitingApprovalCode = "awaiting_approval";

    public static bool ParticipatesInOperations(Data.Entities.Host host) =>
        host.ApprovalState == ApprovalState.Approved && !host.IsRevoked;

    public static void EnsureApprovedForAgentOps(Data.Entities.Host host)
    {
        if (host.IsRevoked)
        {
            throw new AgentProtocolException("Хост отозван или не найден.")
            {
                StatusCode = StatusCodes.Status403Forbidden,
            };
        }

        if (host.ApprovalState != ApprovalState.Approved)
        {
            throw new AgentProtocolException("Ожидает подтверждения администратора в панели.")
            {
                StatusCode = StatusCodes.Status403Forbidden,
                ErrorCode = AwaitingApprovalCode,
            };
        }
    }
}