using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.DirectoryServices.Protocols;

namespace MkFw.Server.Auth.Ad;

/// <summary>
/// Настройка проверки сертификата LDAPS: Windows — колбэк (цепочка + имя + EKU);
/// Linux — libldap (проверка всегда включена) + TrustedCertificatesDirectory.
/// VerifyServerCertificate на Linux не поддерживается (.NET / OpenLDAP).
/// </summary>
public static class LdapTlsSetup
{
    public const string LinuxReqCertEnv = "LDAPTLS_REQCERT";
    public const string ServerAuthEkuOid = "1.3.6.1.5.5.7.3.1";

    /// <summary>Колбэк VerifyServerCertificate назначается только на Windows.</summary>
    public static bool UsesVerifyServerCertificateCallback => OperatingSystem.IsWindows();

    /// <summary>
    /// На Linux проверка сертификата всегда включена; ad.validate_certificate=false игнорируется.
    /// Env LDAPTLS_REQCERT не выставляем (native libldap его из Environment.SetEnvironmentVariable не видит).
    /// </summary>
    public static void Configure(LdapConnection connection, LdapConnectionRequest request)
    {
        if (!request.UseSsl)
        {
            return;
        }

        if (OperatingSystem.IsWindows())
        {
            var expectedHost = request.Host;
            var validate = request.ValidateCertificate;
            connection.SessionOptions.VerifyServerCertificate += (_, certificate) =>
            {
                if (!validate)
                {
                    return true;
                }

                return ValidateWindowsCertificate(certificate, expectedHost);
            };
            return;
        }

        // Linux / non-Windows: колбэк не назначаем. CA — TrustedCertificatesDirectory.
        if (!string.IsNullOrWhiteSpace(request.TrustedCertificatesDirectory)
            && Directory.Exists(request.TrustedCertificatesDirectory))
        {
            connection.SessionOptions.TrustedCertificatesDirectory = request.TrustedCertificatesDirectory;
            connection.SessionOptions.StartNewTlsSessionContext();
        }
    }

    /// <summary>Цепочка + SAN/CN + EKU serverAuth (если EKU есть) против ожидаемого хоста.</summary>
    public static bool ValidateWindowsCertificate(X509Certificate? certificate, string expectedHost)
    {
        if (certificate is null || string.IsNullOrWhiteSpace(expectedHost))
        {
            return false;
        }

        using var cert = certificate as X509Certificate2 ?? new X509Certificate2(certificate);
        using var chain = new X509Chain();
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        if (!chain.Build(cert))
        {
            return false;
        }

        if (!HasServerAuthIfEkuPresent(cert))
        {
            return false;
        }

        return MatchesHostName(cert, expectedHost);
    }

    /// <summary>Если в сертификате есть EKU — среди них обязан быть serverAuth.</summary>
    public static bool HasServerAuthIfEkuPresent(X509Certificate2 cert)
    {
        X509EnhancedKeyUsageExtension? ekuExt = null;
        foreach (var ext in cert.Extensions)
        {
            if (ext is X509EnhancedKeyUsageExtension eku)
            {
                ekuExt = eku;
                break;
            }
        }

        if (ekuExt is null || ekuExt.EnhancedKeyUsages.Count == 0)
        {
            return true;
        }

        foreach (Oid oid in ekuExt.EnhancedKeyUsages)
        {
            if (string.Equals(oid.Value, ServerAuthEkuOid, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    public static bool MatchesHostName(X509Certificate2 cert, string expectedHost)
    {
        if (string.IsNullOrWhiteSpace(expectedHost))
        {
            return false;
        }

        var host = expectedHost.Trim().TrimEnd('.');
        // IP в ad.server — сравниваем с SAN IP / CN (MatchesHostname — для DNS-имён).
        if (IPAddress.TryParse(host, out _))
        {
            foreach (var name in EnumerateNames(cert))
            {
                if (string.Equals(name, host, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }

            return false;
        }

        return cert.MatchesHostname(host);
    }

    private static IEnumerable<string> EnumerateNames(X509Certificate2 cert)
    {
        yield return cert.GetNameInfo(X509NameType.DnsName, false);
        yield return cert.GetNameInfo(X509NameType.SimpleName, false);

        foreach (var ext in cert.Extensions)
        {
            if (ext.Oid?.Value != "2.5.29.17")
            {
                continue;
            }

            var formatted = ext.Format(false);
            foreach (var part in formatted.Split([',', '\n', '\r'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                var idx = part.IndexOf('=');
                yield return idx >= 0 ? part[(idx + 1)..].Trim() : part;
            }
        }
    }
}
