namespace MkFw.Server.Auth.Ad;

public static class AdLoginNormalizer
{
    /// <summary>
    /// Нормализация логина к sAMAccountName (нижний регистр) и опциональному домену.
    /// Принимает: user, DOMAIN\user, user@domain.
    /// </summary>
    public static NormalizedLogin Normalize(string raw)
    {
        var trimmed = (raw ?? string.Empty).Trim();
        if (trimmed.Length == 0)
        {
            return new NormalizedLogin(string.Empty, null, string.Empty);
        }

        string sam;
        string? domain = null;

        var at = trimmed.IndexOf('@');
        if (at > 0 && at < trimmed.Length - 1 && !trimmed.Contains('\\'))
        {
            sam = trimmed[..at];
            domain = trimmed[(at + 1)..];
        }
        else
        {
            var slash = trimmed.IndexOf('\\');
            if (slash > 0 && slash < trimmed.Length - 1)
            {
                domain = trimmed[..slash];
                sam = trimmed[(slash + 1)..];
            }
            else
            {
                sam = trimmed;
            }
        }

        sam = sam.Trim();
        domain = string.IsNullOrWhiteSpace(domain) ? null : domain.Trim();
        var key = sam.ToLowerInvariant();
        return new NormalizedLogin(sam, domain, key);
    }

    public readonly record struct NormalizedLogin(string SamAccountName, string? Domain, string LookupKey);
}
