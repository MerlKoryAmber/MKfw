using System.Security.Cryptography.X509Certificates;

namespace MkFw.Server.Pki;

/// <summary>
/// Свой сертификат панели (порт панели): PEM-сертификат (лист + цепочка) и PEM-ключ.
/// Канал агентов всегда остаётся на внутреннем CA MK FW.
/// </summary>
public sealed class PanelCertificateLoader
{
    public required X509Certificate2 Certificate { get; init; }

    public required X509Certificate2Collection Chain { get; init; }

    public static PanelCertificateLoader Load(string certPath, string keyPath)
    {
        if (!File.Exists(certPath))
        {
            throw new InvalidOperationException($"Сертификат панели не найден: {certPath}");
        }

        if (!File.Exists(keyPath))
        {
            throw new InvalidOperationException($"Ключ сертификата панели не найден: {keyPath}");
        }

        using var pem = X509Certificate2.CreateFromPemFile(certPath, keyPath);
        // Переимпорт через PKCS#12: на Windows SslStream не работает с эфемерным ключом из PEM.
        var flags = OperatingSystem.IsWindows()
            ? X509KeyStorageFlags.Exportable | X509KeyStorageFlags.UserKeySet
            : X509KeyStorageFlags.EphemeralKeySet;
        var certificate = X509CertificateLoader.LoadPkcs12(pem.Export(X509ContentType.Pfx), password: null, flags);

        var now = DateTime.Now;
        if (certificate.NotAfter < now || certificate.NotBefore > now)
        {
            throw new InvalidOperationException(
                $"Сертификат панели вне срока действия: {certificate.NotBefore:u} — {certificate.NotAfter:u}");
        }

        var all = new X509Certificate2Collection();
        all.ImportFromPemFile(certPath);
        var chain = new X509Certificate2Collection();
        foreach (var cert in all)
        {
            if (!string.Equals(cert.Thumbprint, certificate.Thumbprint, StringComparison.OrdinalIgnoreCase))
            {
                chain.Add(cert);
            }
        }

        return new PanelCertificateLoader { Certificate = certificate, Chain = chain };
    }
}
