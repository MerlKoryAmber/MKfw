using System.DirectoryServices.Protocols;
using System.Net;
using System.Text;

namespace MkFw.Server.Auth.Ad;

public sealed class ProtocolsLdapClient : ILdapClient
{
    public Task<LdapBindResult> BindAsync(LdapConnectionRequest request, CancellationToken cancellationToken = default) =>
        Task.Run(() => BindCore(request), cancellationToken);

    public Task<LdapSearchResult> SearchAsync(LdapSearchRequest request, CancellationToken cancellationToken = default) =>
        Task.Run(() => SearchCore(request), cancellationToken);

    private static LdapBindResult BindCore(LdapConnectionRequest request)
    {
        if (string.IsNullOrWhiteSpace(request.BindPassword))
        {
            return new LdapBindResult
            {
                Succeeded = false,
                ErrorMessageRu = "Пустой пароль запрещён (анонимный bind не допускается).",
            };
        }

        try
        {
            using var connection = CreateConnection(request);
            connection.Bind(new NetworkCredential(request.BindIdentity, request.BindPassword));
            return new LdapBindResult { Succeeded = true };
        }
        catch (Exception ex)
        {
            return new LdapBindResult
            {
                Succeeded = false,
                ErrorMessageRu = ToRussianError(ex),
            };
        }
    }

    private static LdapSearchResult SearchCore(LdapSearchRequest request)
    {
        if (string.IsNullOrWhiteSpace(request.Connection.BindPassword))
        {
            return new LdapSearchResult
            {
                Succeeded = false,
                ErrorMessageRu = "Пустой пароль запрещён (анонимный bind не допускается).",
            };
        }

        try
        {
            using var connection = CreateConnection(request.Connection);
            connection.Bind(new NetworkCredential(request.Connection.BindIdentity, request.Connection.BindPassword));

            var search = new SearchRequest(
                request.BaseDn,
                request.Filter,
                SearchScope.Subtree,
                request.Attributes.Count == 0 ? null : request.Attributes.ToArray());
            search.SizeLimit = request.SizeLimit;

            var response = (SearchResponse)connection.SendRequest(search);
            var entries = new List<LdapEntry>();
            foreach (SearchResultEntry entry in response.Entries)
            {
                var attrs = new Dictionary<string, IReadOnlyList<string>>(StringComparer.OrdinalIgnoreCase);
                foreach (DirectoryAttribute attr in entry.Attributes.Values)
                {
                    var values = new List<string>();
                    for (var i = 0; i < attr.Count; i++)
                    {
                        var v = attr[i];
                        values.Add(v switch
                        {
                            string s => s,
                            byte[] bytes => Encoding.UTF8.GetString(bytes),
                            _ => v?.ToString() ?? string.Empty,
                        });
                    }

                    attrs[attr.Name] = values;
                }

                entries.Add(new LdapEntry { Dn = entry.DistinguishedName, Attributes = attrs });
            }

            return new LdapSearchResult { Succeeded = true, Entries = entries };
        }
        catch (Exception ex)
        {
            return new LdapSearchResult
            {
                Succeeded = false,
                ErrorMessageRu = ToRussianError(ex),
            };
        }
    }

    private static LdapConnection CreateConnection(LdapConnectionRequest request)
    {
        var identifier = new LdapDirectoryIdentifier(request.Host, request.Port, fullyQualifiedDnsHostName: false, connectionless: false);
        var connection = new LdapConnection(identifier)
        {
            Timeout = TimeSpan.FromSeconds(Math.Clamp(request.TimeoutSeconds, 1, 120)),
            AuthType = AuthType.Basic,
            SessionOptions =
            {
                ProtocolVersion = 3,
                SecureSocketLayer = request.UseSsl,
            },
        };

        LdapTlsSetup.Configure(connection, request);
        return connection;
    }

    private static string ToRussianError(Exception ex) => ex switch
    {
        LdapException ldap when ldap.ErrorCode == 49 => "Неверный логин или пароль (отклонено каталогом).",
        LdapException ldap when ldap.ErrorCode is 81 or 91 => "Сервер каталога недоступен или не отвечает.",
        LdapException ldap => $"Ошибка LDAP ({ldap.ErrorCode}): {Sanitize(ldap.Message)}",
        OperationCanceledException => "Превышено время ожидания ответа каталога.",
        TimeoutException => "Превышено время ожидания ответа каталога.",
        _ => $"Не удалось связаться с каталогом: {Sanitize(ex.Message)}",
    };

    private static string Sanitize(string message)
    {
        if (string.IsNullOrWhiteSpace(message))
        {
            return "неизвестная ошибка";
        }

        return message.Length > 240 ? message[..240] + "…" : message;
    }
}
