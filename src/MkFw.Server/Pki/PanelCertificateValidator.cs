using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace MkFw.Server.Pki;

/// <summary>Проверки сертификата панели до применения (образец — admanager HttpsHost).</summary>
public static class PanelCertificateValidator
{
    public const string ServerAuthOid = "1.3.6.1.5.5.7.3.1";

    public static PanelCertificateValidationResult ValidateLoaded(
        X509Certificate2 certificate,
        X509Certificate2Collection? chain,
        string? panelHostHint)
    {
        if (!certificate.HasPrivateKey)
        {
            return PanelCertificateValidationResult.Fail(
                "В файле нет закрытого ключа — нужен сертификат вместе с ключом (PFX или PEM-ключ).");
        }

        var keyProblem = ProbePrivateKey(certificate);
        if (keyProblem is not null)
        {
            return PanelCertificateValidationResult.Fail(keyProblem);
        }

        var now = DateTime.UtcNow;
        if (certificate.NotAfter.ToUniversalTime() < now)
        {
            return PanelCertificateValidationResult.Fail(
                $"Срок действия сертификата истёк ({certificate.NotAfter:dd.MM.yyyy}).");
        }

        if (certificate.NotBefore.ToUniversalTime() > now)
        {
            return PanelCertificateValidationResult.Fail(
                $"Срок действия сертификата ещё не начался ({certificate.NotBefore:dd.MM.yyyy}).");
        }

        if (!HasServerAuth(certificate))
        {
            return PanelCertificateValidationResult.Fail(
                "Сертификат не предназначен для серверной аутентификации (нет EKU «Server Authentication»).");
        }

        try
        {
            TlsSelfTest(certificate);
        }
        catch (InvalidOperationException ex)
        {
            return PanelCertificateValidationResult.Fail(ex.Message);
        }

        var sanMismatch = false;
        string? sanWarning = null;
        if (!string.IsNullOrWhiteSpace(panelHostHint) && !SanMatchesHost(certificate, panelHostHint))
        {
            sanMismatch = true;
            sanWarning =
                $"Ни одно имя в сертификате (SAN/CN) не совпадает с адресом панели «{panelHostHint}». " +
                "Браузер покажет предупреждение. Применить всё равно?";
        }

        _ = PanelCertificateMaterial.TryBuildChainOrder(certificate, chain, out var incompleteRu);
        var incomplete = incompleteRu is not null;

        return PanelCertificateValidationResult.Success(
            certificate,
            chain,
            sanMismatch,
            sanWarning,
            incomplete,
            incompleteRu);
    }

    public static bool HasServerAuth(X509Certificate2 certificate)
    {
        var eku = certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>().FirstOrDefault();
        return eku is null
               || eku.EnhancedKeyUsages.Cast<Oid>().Any(o => o.Value == ServerAuthOid);
    }

    public static bool SanMatchesHost(X509Certificate2 certificate, string host)
    {
        var needle = host.Trim().TrimEnd('.');
        if (string.IsNullOrEmpty(needle))
        {
            return true;
        }

        // убрать порт
        if (needle.Contains(':', StringComparison.Ordinal) && !IPAddress.TryParse(needle, out _))
        {
            // host:port или [ipv6]:port
            if (needle.StartsWith('[') && needle.Contains(']', StringComparison.Ordinal))
            {
                var end = needle.IndexOf(']');
                needle = needle[1..end];
            }
            else
            {
                var idx = needle.LastIndexOf(':');
                if (idx > 0 && needle.IndexOf(':') == idx)
                {
                    needle = needle[..idx];
                }
            }
        }

        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var cn = certificate.GetNameInfo(X509NameType.DnsName, forIssuer: false);
        if (!string.IsNullOrWhiteSpace(cn))
        {
            names.Add(cn.TrimEnd('.'));
        }

        // DnsName из GetNameInfo — один; полный список SAN — из Format расширения.
        AddSanEntries(certificate, names);

        if (IPAddress.TryParse(needle, out var ip))
        {
            return names.Contains(ip.ToString());
        }

        return names.Contains(needle)
               || names.Any(n => n.StartsWith("*.", StringComparison.Ordinal)
                                 && needle.EndsWith(n[1..], StringComparison.OrdinalIgnoreCase));
    }

    private static void AddSanEntries(X509Certificate2 certificate, HashSet<string> names)
    {
        foreach (var ext in certificate.Extensions)
        {
            if (ext.Oid?.Value != "2.5.29.17")
            {
                continue;
            }

            // Формат Friendly: "DNS Name=foo, IP Address=1.2.3.4"
            var formatted = ext.Format(true);
            foreach (var line in formatted.Split(['\r', '\n', ','], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                const string dns = "DNS Name=";
                const string ip = "IP Address=";
                if (line.StartsWith(dns, StringComparison.OrdinalIgnoreCase))
                {
                    names.Add(line[dns.Length..].Trim().TrimEnd('.'));
                }
                else if (line.StartsWith(ip, StringComparison.OrdinalIgnoreCase))
                {
                    names.Add(line[ip.Length..].Trim());
                }
            }
        }
    }

    public static string? ProbePrivateKey(X509Certificate2 certificate)
    {
        try
        {
            var data = new byte[] { 1, 2, 3 };
            using var rsa = certificate.GetRSAPrivateKey();
            if (rsa is not null)
            {
                rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                return null;
            }

            using var ec = certificate.GetECDsaPrivateKey();
            if (ec is not null)
            {
                ec.SignData(data, HashAlgorithmName.SHA256);
                return null;
            }

            return "Неподдерживаемый тип закрытого ключа.";
        }
        catch (CryptographicException)
        {
            return "Закрытый ключ недоступен или не соответствует сертификату.";
        }
    }

    /// <summary>Пробное TLS-рукопожатие на loopback (как в admanager).</summary>
    public static void TlsSelfTest(X509Certificate2 certificate)
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try
        {
            var port = ((IPEndPoint)listener.LocalEndpoint).Port;
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            var serverTask = Task.Run(async () =>
            {
                using var sock = await listener.AcceptTcpClientAsync(cts.Token).ConfigureAwait(false);
                using var ssl = new SslStream(sock.GetStream());
                await ssl.AuthenticateAsServerAsync(
                        new SslServerAuthenticationOptions { ServerCertificate = certificate },
                        cts.Token)
                    .ConfigureAwait(false);
            }, cts.Token);

            using (var client = new TcpClient())
            {
                client.Connect(IPAddress.Loopback, port);
                using var ssl = new SslStream(client.GetStream(), leaveInnerStreamOpen: false, (_, _, _, _) => true);
                ssl.AuthenticateAsClientAsync(
                        new SslClientAuthenticationOptions { TargetHost = "localhost" },
                        cts.Token)
                    .GetAwaiter()
                    .GetResult();
            }

            serverTask.GetAwaiter().GetResult();
        }
        catch (Exception ex) when (ex is not InvalidOperationException)
        {
            var e = ex is AggregateException { InnerException: { } ie } ? ie : ex;
            throw new InvalidOperationException(
                "Пробное TLS-рукопожатие с этим сертификатом не удалось: " + e.Message);
        }
        finally
        {
            listener.Stop();
        }
    }
}
