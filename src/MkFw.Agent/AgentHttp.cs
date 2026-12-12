using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using MkFw.Agent.Configuration;

namespace MkFw.Agent;

public static class AgentHttp
{
    public const string ServerAuthOid = "1.3.6.1.5.5.7.3.1";

    /// <summary>Явная проверка EKU serverAuth (не полагаемся только на политику цепочки).</summary>
    public static bool HasServerAuthEku(X509Certificate2 cert)
    {
        foreach (var ext in cert.Extensions)
        {
            if (ext is X509EnhancedKeyUsageExtension eku)
            {
                foreach (var oid in eku.EnhancedKeyUsages)
                {
                    if (oid.Value == ServerAuthOid)
                    {
                        return true;
                    }
                }
            }
        }

        return false;
    }

    /// <param name="pooledConnectionLifetime">
    /// null — пул 2 мин (обычный опрос); Zero — без keep-alive (confirm после применения правил).
    /// </param>
    public static HttpMessageHandler CreateHandler(
        AgentOptions opts,
        X509Certificate2? clientCert = null,
        TimeSpan? pooledConnectionLifetime = null)
    {
        if (string.IsNullOrWhiteSpace(opts.TrustCaPath) || !File.Exists(opts.TrustCaPath))
        {
            throw new InvalidOperationException("Задайте существующий MkFwAgent:TrustCaPath (PEM CA).");
        }

        var caBytes = File.ReadAllBytes(opts.TrustCaPath);
        if (!string.IsNullOrWhiteSpace(opts.CaFingerprintSha256))
        {
            var actual = Convert.ToHexString(SHA256.HashData(caBytes)).ToLowerInvariant();
            var expected = opts.CaFingerprintSha256.Trim().ToLowerInvariant();
            if (!string.Equals(actual, expected, StringComparison.Ordinal))
            {
                throw new InvalidOperationException(
                    $"Отпечаток CA не совпал: ожидалось {expected}, файл даёт {actual}.");
            }
        }

        // Держим CA живым на время жизни handler (callback захватывает ссылку).
        var ca = X509CertificateLoader.LoadCertificate(caBytes);
        var handler = new SocketsHttpHandler
        {
            PooledConnectionLifetime = pooledConnectionLifetime ?? TimeSpan.FromMinutes(2),
            SslOptions =
            {
                RemoteCertificateValidationCallback = (_, cert, _, _) =>
                {
                    if (cert is null)
                    {
                        return false;
                    }

                    // Своя свежая цепочка: объект chain от SslStream на Windows уже несёт политику
                    // SslStream, повторная настройка давала отказ (проверено на Windows 11, PS 5.1 / служба).
                    var serverCert = cert as X509Certificate2 ?? new X509Certificate2(cert);
                    using var own = new X509Chain();
                    own.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                    own.ChainPolicy.CustomTrustStore.Add(ca);
                    own.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                    // Аудит 1b, H2: только сертификат с назначением serverAuth. Клиентские сертификаты
                    // агентов (EKU clientAuth) от того же CA за сервер не сойдут.
                    own.ChainPolicy.ApplicationPolicy.Add(new Oid(ServerAuthOid));
                    return own.Build(serverCert) && HasServerAuthEku(serverCert);
                },
            },
        };

        if (clientCert is not null)
        {
            handler.SslOptions.LocalCertificateSelectionCallback =
                (_, _, _, _, _) => clientCert;
            handler.SslOptions.ClientCertificates = [clientCert];
        }

        // Не дать GC собрать CA, пока жив handler.
        handler.SslOptions.CertificateChainPolicy = null;
        GC.KeepAlive(ca);

        return new CaHoldingHandler(handler, ca);
    }

    /// <summary>Confirm после apply: новый handler без пула, иначе ESTABLISHED keep-alive минует правила.</summary>
    public static HttpMessageHandler CreateConfirmHandler(AgentOptions opts, X509Certificate2 clientCert) =>
        CreateHandler(opts, clientCert, pooledConnectionLifetime: TimeSpan.Zero);

    /// <summary>Держит CA и внутренний handler вместе.</summary>
    private sealed class CaHoldingHandler(HttpMessageHandler inner, X509Certificate2 ca) : DelegatingHandler(inner)
    {
        protected override void Dispose(bool disposing)
        {
            base.Dispose(disposing);
            if (disposing)
            {
                ca.Dispose();
            }
        }
    }
}
