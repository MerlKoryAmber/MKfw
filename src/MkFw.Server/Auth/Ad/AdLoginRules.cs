namespace MkFw.Server.Auth.Ad;

/// <summary>
/// Правила входа AD из образца admanager DomainAuthenticator (CLAUDE.md §16).
/// SDS.Protocols вместо DirectoryServices — сервер на Linux.
/// </summary>
public static class AdLoginRules
{
    public const string AccountDisabledBitFilter = "(!(userAccountControl:1.2.840.113556.1.4.803:=2))";

    /// <summary>Логин в верхний регистр (как UpperLogin в admanager): DOMAIN\USER, USER@suffix.</summary>
    public static string UpperLogin(string userName)
    {
        var slash = userName.IndexOf('\\');
        if (slash >= 0)
        {
            return userName[..(slash + 1)] + userName[(slash + 1)..].ToUpperInvariant();
        }

        var at = userName.IndexOf('@');
        if (at >= 0)
        {
            return userName[..at].ToUpperInvariant() + userName[at..];
        }

        return userName.ToUpperInvariant();
    }

    /// <summary>
    /// Форма bind (как DomainAuthenticator): имя без домена → DOMAIN\USER; затем UpperLogin.
    /// </summary>
    public static string PrepareLogin(string login, string domain)
    {
        var trimmed = (login ?? string.Empty).Trim();
        if (trimmed.Length == 0)
        {
            return string.Empty;
        }

        if (!trimmed.Contains('\\') && !trimmed.Contains('@') && !string.IsNullOrWhiteSpace(domain))
        {
            trimmed = domain + "\\" + trimmed;
        }

        return UpperLogin(trimmed);
    }

    /// <summary>Ключ блокировки = PrepareLogin в верхнем регистре целиком (совпадает с bind).</summary>
    public static string LockoutKeyFromPrepared(string prepared) =>
        prepared.Trim().ToUpperInvariant();

    /// <summary>Логины AD только ASCII (до bind) — иначе отказ.</summary>
    public static bool IsAsciiLogin(string prepared)
    {
        foreach (var c in prepared)
        {
            if (c > 0x7F)
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>SID учётки принадлежит домену: «S-1-5-21-a-b-c» + «-RID».</summary>
    public static bool SidInDomain(string sid, string domainSid) =>
        sid.StartsWith(domainSid + "-", StringComparison.OrdinalIgnoreCase)
        && sid.Length > domainSid.Length + 1
        && sid[(domainSid.Length + 1)..].All(char.IsDigit);

    /// <summary>Domain Admins — только domainSid-512 (не любой …-512 из sIDHistory).</summary>
    public static bool IsDomainAdminsSid(string sid, string domainSid) =>
        !string.IsNullOrWhiteSpace(domainSid)
        && string.Equals(sid, domainSid + "-512", StringComparison.OrdinalIgnoreCase);

    public static string BaseDnFromDomain(string domain)
    {
        var parts = domain.Split('.', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        return string.Join(",", parts.Select(p => "DC=" + p));
    }

    /// <summary>
    /// Base DN обязан совпадать с корнем домена или быть OU внутри него.
    /// null — ок; иначе текст ошибки для поля.
    /// </summary>
    public static string? ValidateBaseDnForDomain(string domain, string baseDn)
    {
        domain = (domain ?? string.Empty).Trim();
        baseDn = (baseDn ?? string.Empty).Trim();
        if (string.IsNullOrWhiteSpace(domain) || string.IsNullOrWhiteSpace(baseDn))
        {
            return null;
        }

        var expected = BaseDnFromDomain(domain);
        if (string.Equals(baseDn, expected, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        if (baseDn.EndsWith("," + expected, StringComparison.OrdinalIgnoreCase)
            || baseDn.EndsWith("," + expected.ToLowerInvariant(), StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        // Нормализуем сравнение без учёта регистра частей DC=
        if (NormalizeDn(baseDn).EndsWith("," + NormalizeDn(expected), StringComparison.Ordinal)
            || string.Equals(NormalizeDn(baseDn), NormalizeDn(expected), StringComparison.Ordinal))
        {
            return null;
        }

        return $"Base DN должен быть корнем домена «{expected}» или OU внутри него.";
    }

    /// <summary>Base DN — не корень домена (OU/CN) → для SID домена нужен корень.</summary>
    public static bool IsOuBaseDn(string domain, string baseDn)
    {
        domain = (domain ?? string.Empty).Trim();
        baseDn = (baseDn ?? string.Empty).Trim();
        if (string.IsNullOrWhiteSpace(domain) || string.IsNullOrWhiteSpace(baseDn))
        {
            return false;
        }

        var expected = BaseDnFromDomain(domain);
        return !string.Equals(NormalizeDn(baseDn), NormalizeDn(expected), StringComparison.Ordinal);
    }

    private static string NormalizeDn(string dn) =>
        string.Join(",", SplitDn(dn).Select(p => p.Trim().ToUpperInvariant()));

    public static IReadOnlyList<string> ParseServerList(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return [];
        }

        var list = new List<string>();
        foreach (var line in raw.Replace(',', '\n').Replace(';', '\n').Split('\n'))
        {
            var s = line.Trim();
            if (s.Length == 0)
            {
                continue;
            }

            if (!list.Contains(s, StringComparer.OrdinalIgnoreCase))
            {
                list.Add(s);
            }
        }

        return list;
    }

    public static string SerializeServerList(IEnumerable<string> servers) =>
        string.Join(Environment.NewLine, servers.Where(s => !string.IsNullOrWhiteSpace(s)).Select(s => s.Trim()));

    /// <summary>
    /// Ключ LDAP-фильтра пользователя (как в DomainAuthenticator):
    /// DOMAIN\user → sAMAccountName; user@suffix → UPN; иначе sAMAccountName.
    /// </summary>
    public static string BuildUserFilterKey(string userName)
    {
        var slash = userName.IndexOf('\\');
        if (slash >= 0)
        {
            return $"(sAMAccountName={LdapFilterEscape.Escape(userName[(slash + 1)..])})";
        }

        if (userName.Contains('@'))
        {
            return $"(userPrincipalName={LdapFilterEscape.Escape(userName)})";
        }

        return $"(sAMAccountName={LdapFilterEscape.Escape(userName)})";
    }

    public static string BuildUserSearchFilter(string userName) =>
        $"(&(objectCategory=person)(objectClass=user){BuildUserFilterKey(userName)}{AccountDisabledBitFilter})";

    public static string? SidFromBytes(byte[]? raw) => SidCodec.ToString(raw);

    public static bool IsSidAttribute(string name) =>
        name.Equals("objectSid", StringComparison.OrdinalIgnoreCase)
        || name.Equals("tokenGroups", StringComparison.OrdinalIgnoreCase)
        || name.Equals("objectGUID", StringComparison.OrdinalIgnoreCase);

    /// <summary>Путь OU для UI (из admanager DnFormat.Friendly), без DC=.</summary>
    public static string FriendlyDnPath(string? dn)
    {
        if (string.IsNullOrWhiteSpace(dn))
        {
            return "";
        }

        var parts = SplitDn(dn)
            .Where(p => !p.StartsWith("DC=", StringComparison.OrdinalIgnoreCase))
            .Select(p =>
            {
                var i = p.IndexOf('=');
                return i >= 0 ? p[(i + 1)..].Trim().Replace("\\,", ",", StringComparison.Ordinal) : p.Trim();
            })
            .ToList();
        parts.Reverse();
        return parts.Count == 0 ? "(корень домена)" : string.Join(" / ", parts);
    }

    public static string ObjectNameFromDn(string? dn)
    {
        if (string.IsNullOrWhiteSpace(dn))
        {
            return "";
        }

        var first = SplitDn(dn).FirstOrDefault() ?? dn;
        if (first.StartsWith("DC=", StringComparison.OrdinalIgnoreCase))
        {
            return "(корень домена)";
        }

        var i = first.IndexOf('=');
        return (i >= 0 ? first[(i + 1)..] : first).Replace("\\,", ",", StringComparison.Ordinal).Trim();
    }

    private static IEnumerable<string> SplitDn(string dn)
    {
        var cur = new System.Text.StringBuilder();
        for (var i = 0; i < dn.Length; i++)
        {
            var c = dn[i];
            if (c == ',' && (i == 0 || dn[i - 1] != '\\'))
            {
                yield return cur.ToString();
                cur.Clear();
            }
            else
            {
                cur.Append(c);
            }
        }

        if (cur.Length > 0)
        {
            yield return cur.ToString();
        }
    }
}
