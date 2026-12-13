using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace MkFw.Server.Pki;

/// <summary>
/// Генерация и повторное использование внутреннего CA и серверного сертификата в DataDir/pki.
/// </summary>
public sealed class PkiBootstrap
{
    public const string CaCertFileName = "ca.crt.pem";
    public const string CaKeyFileName = "ca.key.pem";
    public const string ServerCertFileName = "server.crt.pem";
    public const string ServerKeyFileName = "server.key.pem";
    public const string ServerPfxFileName = "server.pfx";

    public required X509Certificate2 CaCertificate { get; init; }

    public required X509Certificate2 ServerCertificate { get; init; }

    public required string PkiDirectory { get; init; }

    public static PkiBootstrap Ensure(string dataDir, ILogger? logger = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(dataDir);

        var pkiDir = Path.Combine(dataDir, "pki");
        Directory.CreateDirectory(pkiDir);

        var caCertPath = Path.Combine(pkiDir, CaCertFileName);
        var caKeyPath = Path.Combine(pkiDir, CaKeyFileName);
        var serverCertPath = Path.Combine(pkiDir, ServerCertFileName);
        var serverKeyPath = Path.Combine(pkiDir, ServerKeyFileName);
        var serverPfxPath = Path.Combine(pkiDir, ServerPfxFileName);

        if (File.Exists(caCertPath)
            && File.Exists(caKeyPath)
            && File.Exists(serverCertPath)
            && File.Exists(serverKeyPath)
            && File.Exists(serverPfxPath))
        {
            logger?.LogInformation("PKI: переиспользуем сертификаты из {PkiDir}", pkiDir);
            var ca = LoadCertificateWithKey(caCertPath, caKeyPath);
            var server = LoadServerPfx(serverPfxPath);
            return new PkiBootstrap
            {
                CaCertificate = ca,
                ServerCertificate = server,
                PkiDirectory = pkiDir,
            };
        }

        logger?.LogInformation("PKI: создаём CA и серверный сертификат в {PkiDir}", pkiDir);

        using var caKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var caRequest = new CertificateRequest(
            "CN=MK FW Internal CA",
            caKey,
            HashAlgorithmName.SHA256);
        caRequest.CertificateExtensions.Add(
            new X509BasicConstraintsExtension(certificateAuthority: true, hasPathLengthConstraint: false, pathLengthConstraint: 0, critical: true));
        caRequest.CertificateExtensions.Add(
            new X509SubjectKeyIdentifierExtension(caRequest.PublicKey, critical: false));
        caRequest.CertificateExtensions.Add(
            new X509KeyUsageExtension(
                X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign,
                critical: true));

        var now = DateTimeOffset.UtcNow;
        using var caCert = caRequest.CreateSelfSigned(now.AddDays(-1), now.AddYears(10));

        using var serverKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var serverRequest = new CertificateRequest(
            $"CN={ResolveHostName()}",
            serverKey,
            HashAlgorithmName.SHA256);
        serverRequest.CertificateExtensions.Add(
            new X509BasicConstraintsExtension(false, false, 0, critical: true));
        serverRequest.CertificateExtensions.Add(
            new X509SubjectKeyIdentifierExtension(serverRequest.PublicKey, critical: false));
        serverRequest.CertificateExtensions.Add(
            new X509KeyUsageExtension(
                X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment,
                critical: true));
        serverRequest.CertificateExtensions.Add(
            new X509EnhancedKeyUsageExtension(
                [new Oid("1.3.6.1.5.5.7.3.1")],
                critical: true));
        serverRequest.CertificateExtensions.Add(BuildSanExtension());

        var serial = new byte[16];
        RandomNumberGenerator.Fill(serial);
        serial[0] &= 0x7F;

        using var serverCert = serverRequest.Create(
            caCert,
            now.AddDays(-1),
            now.AddYears(2),
            serial);

        // CreateSelfSigned уже с ключом; Create (подписанный CA) — без ключа.
        using var serverWithKey = serverCert.CopyWithPrivateKey(serverKey);

        WritePemCertificate(caCertPath, caCert);
        WritePemPrivateKey(caKeyPath, caKey);
        WritePemCertificate(serverCertPath, serverWithKey);
        WritePemPrivateKey(serverKeyPath, serverKey);

        var pfxBytes = serverWithKey.Export(X509ContentType.Pfx, password: string.Empty);
        File.WriteAllBytes(serverPfxPath, pfxBytes);
        RestrictKeyFilePermissions(serverPfxPath);

        var result = new PkiBootstrap
        {
            CaCertificate = LoadCertificateWithKey(caCertPath, caKeyPath),
            ServerCertificate = LoadServerPfx(serverPfxPath),
            PkiDirectory = pkiDir,
        };

        return result;
    }

    private static X509KeyStorageFlags KeyStorageFlags =>
        OperatingSystem.IsWindows()
            ? X509KeyStorageFlags.Exportable | X509KeyStorageFlags.UserKeySet
            : X509KeyStorageFlags.EphemeralKeySet;

    private static X509Certificate2 LoadServerPfx(string path) =>
        X509CertificateLoader.LoadPkcs12FromFile(
            path,
            password: null,
            KeyStorageFlags);

    private static X509Certificate2 LoadCertificateWithKey(string certPath, string keyPath)
    {
        var certPem = File.ReadAllText(certPath);
        var keyPem = File.ReadAllText(keyPath);
        using var cert = X509Certificate2.CreateFromPem(certPem, keyPem);
        return X509CertificateLoader.LoadPkcs12(
            cert.Export(X509ContentType.Pfx),
            password: null,
            KeyStorageFlags);
    }

    private static void WritePemCertificate(string path, X509Certificate2 certificate)
    {
        var builder = new StringBuilder();
        builder.AppendLine("-----BEGIN CERTIFICATE-----");
        builder.AppendLine(Convert.ToBase64String(certificate.RawData, Base64FormattingOptions.InsertLineBreaks));
        builder.AppendLine("-----END CERTIFICATE-----");
        File.WriteAllText(path, builder.ToString());
        RestrictKeyFilePermissions(path);
    }

    private static void WritePemPrivateKey(string path, ECDsa key)
    {
        var builder = new StringBuilder();
        builder.AppendLine("-----BEGIN PRIVATE KEY-----");
        builder.AppendLine(Convert.ToBase64String(key.ExportPkcs8PrivateKey(), Base64FormattingOptions.InsertLineBreaks));
        builder.AppendLine("-----END PRIVATE KEY-----");
        File.WriteAllText(path, builder.ToString());
        RestrictKeyFilePermissions(path);
    }

    private static void RestrictKeyFilePermissions(string path)
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
    }

    private static string ResolveHostName()
    {
        try
        {
            return Dns.GetHostName();
        }
        catch
        {
            return "mkfw-server";
        }
    }

    private static X509Extension BuildSanExtension()
    {
        var builder = new SubjectAlternativeNameBuilder();
        builder.AddDnsName("localhost");
        builder.AddIpAddress(IPAddress.Loopback);
        builder.AddIpAddress(IPAddress.IPv6Loopback);

        var hostName = ResolveHostName();
        if (!string.IsNullOrWhiteSpace(hostName))
        {
            builder.AddDnsName(hostName);
        }

        foreach (var address in EnumerateLocalAddresses())
        {
            builder.AddIpAddress(address);
        }

        return builder.Build();
    }

    private static IEnumerable<IPAddress> EnumerateLocalAddresses()
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (ni.OperationalStatus != OperationalStatus.Up)
            {
                continue;
            }

            foreach (var uni in ni.GetIPProperties().UnicastAddresses)
            {
                var address = uni.Address;
                if (address.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
                {
                    continue;
                }

                if (address.IsIPv6LinkLocal)
                {
                    continue;
                }

                if (seen.Add(address.ToString()))
                {
                    yield return address;
                }
            }
        }
    }
}
