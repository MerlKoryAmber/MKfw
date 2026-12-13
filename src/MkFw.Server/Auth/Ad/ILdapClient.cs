namespace MkFw.Server.Auth.Ad;

/// <summary>Абстракция LDAP для тестов (фейк) и продакшена (DirectoryServices.Protocols).</summary>
public interface ILdapClient
{
    Task<LdapBindResult> BindAsync(LdapConnectionRequest request, CancellationToken cancellationToken = default);

    Task<LdapSearchResult> SearchAsync(LdapSearchRequest request, CancellationToken cancellationToken = default);
}

public sealed class LdapConnectionRequest
{
    public required string Host { get; init; }

    public required int Port { get; init; }

    public required bool UseSsl { get; init; }

    public required bool ValidateCertificate { get; init; }

    /// <summary>Каталог PEM CA для libldap (Linux). Пусто — системный дефолт настройки.</summary>
    public string? TrustedCertificatesDirectory { get; init; }

    public required int TimeoutSeconds { get; init; }

    /// <summary>DN пользователя/сервисной учётки (bind только по DN после поиска).</summary>
    public required string BindIdentity { get; init; }

    public required string BindPassword { get; init; }
}

public sealed class LdapBindResult
{
    public bool Succeeded { get; init; }

    public string? ErrorMessageRu { get; init; }
}

public sealed class LdapSearchRequest
{
    public required LdapConnectionRequest Connection { get; init; }

    public required string BaseDn { get; init; }

    public required string Filter { get; init; }

    public IReadOnlyList<string> Attributes { get; init; } = [];

    public int SizeLimit { get; init; } = 50;
}

public sealed class LdapSearchResult
{
    public bool Succeeded { get; init; }

    public string? ErrorMessageRu { get; init; }

    public IReadOnlyList<LdapEntry> Entries { get; init; } = [];
}

public sealed class LdapEntry
{
    public required string Dn { get; init; }

    public IReadOnlyDictionary<string, IReadOnlyList<string>> Attributes { get; init; } =
        new Dictionary<string, IReadOnlyList<string>>(StringComparer.OrdinalIgnoreCase);
}
