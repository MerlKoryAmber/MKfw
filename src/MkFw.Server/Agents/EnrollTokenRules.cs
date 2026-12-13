using MkFw.Server.Data.Entities;

namespace MkFw.Server.Agents;

public static class EnrollTokenRules
{
    public static readonly DateTimeOffset PerpetualExpiresUtc =
        new(2099, 12, 31, 23, 59, 59, TimeSpan.Zero);

    public static bool IsValid(EnrollToken token, DateTimeOffset now)
    {
        if (token.RevokedAtUtc is not null)
        {
            return false;
        }

        if (token.ExpiresAtUtc <= now)
        {
            return false;
        }

        if (token.MaxUses > 0 && token.UsedCount >= token.MaxUses)
        {
            return false;
        }

        return true;
    }
}