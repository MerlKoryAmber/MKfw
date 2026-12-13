using MkFw.Server.Data.Entities;

namespace MkFw.Server.Agents;

public static class HostQueries
{
    public static IQueryable<Data.Entities.Host> WhereOpsParticipating(this IQueryable<Data.Entities.Host> query) =>
        query.Where(h => !h.IsRevoked && h.ApprovalState == ApprovalState.Approved);
}