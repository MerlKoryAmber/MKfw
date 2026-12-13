using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace MkFw.Server.Pki;

/// <summary>Загрузка PFX/PEM в память с переимпортом для Windows SslStream.</summary>
public static class PanelCertificateMaterial
{
    public const string UploadedPfxFileName = "panel-upload.pfx";
    public const string UploadedCertPemFileName = "panel-upload.crt.pem";
    public const string UploadedKeyPemFileName = "panel-upload.key.pem";

    private static X509KeyStorageFlags KeyFlags =>
        OperatingSystem.IsWindows()
            ? X509KeyStorageFlags.Exportable | X509KeyStorageFlags.UserKeySet
            : X509KeyStorageFlags.EphemeralKeySet;

    public static (X509Certificate2 Certificate, X509Certificate2Collection Chain) LoadPfx(
        byte[] pfxBytes,
        string? password)
    {
        if (pfxBytes.Length == 0)
        {
            throw new InvalidOperationException("Файл PFX пуст.");
        }

        X509Certificate2Collection collection;
        try
        {
            collection = X509CertificateLoader.LoadPkcs12Collection(
                pfxBytes,
                password,
                KeyFlags | X509KeyStorageFlags.Exportable);
        }
        catch (CryptographicException ex)
        {
            throw new InvalidOperationException(PfxErrorRu(ex));
        }

        var leaf = collection
            .Cast<X509Certificate2>()
            .FirstOrDefault(c => c.HasPrivateKey)
            ?? throw new InvalidOperationException(
                "В PFX нет закрытого ключа — экспортируйте сертификат вместе с ключом.");

        var chain = new X509Certificate2Collection();
        foreach (var c in collection)
        {
            if (!string.Equals(c.Thumbprint, leaf.Thumbprint, StringComparison.OrdinalIgnoreCase))
            {
                chain.Add(c);
            }
        }

        // Переимпорт листа отдельно — стабильный ключ для SslStream.
        var durable = X509CertificateLoader.LoadPkcs12(
            leaf.Export(X509ContentType.Pfx, (string?)null),
            password: null,
            KeyFlags);
        leaf.Dispose();
        return (durable, chain);
    }

    public static (X509Certificate2 Certificate, X509Certificate2Collection Chain) LoadPem(
        string certPem,
        string keyPem,
        string? keyPassword)
    {
        if (string.IsNullOrWhiteSpace(certPem))
        {
            throw new InvalidOperationException("Файл сертификата (PEM) пуст.");
        }

        if (string.IsNullOrWhiteSpace(keyPem))
        {
            throw new InvalidOperationException("Файл ключа (PEM) не указан.");
        }

        X509Certificate2 withKey;
        try
        {
            if (string.IsNullOrEmpty(keyPassword))
            {
                withKey = X509Certificate2.CreateFromPem(certPem, keyPem);
            }
            else
            {
                withKey = X509Certificate2.CreateFromEncryptedPem(certPem, keyPem, keyPassword);
            }
        }
        catch (CryptographicException ex)
        {
            throw new InvalidOperationException(PemErrorRu(ex));
        }
        catch (ArgumentException ex)
        {
            throw new InvalidOperationException("Не удалось разобрать PEM: " + ex.Message);
        }

        using (withKey)
        {
            var durable = X509CertificateLoader.LoadPkcs12(
                withKey.Export(X509ContentType.Pfx, (string?)null),
                password: null,
                KeyFlags);

            var chain = new X509Certificate2Collection();
            var all = new X509Certificate2Collection();
            all.ImportFromPem(certPem);
            foreach (var c in all)
            {
                if (!string.Equals(c.Thumbprint, durable.Thumbprint, StringComparison.OrdinalIgnoreCase))
                {
                    chain.Add(c);
                }
            }

            return (durable, chain);
        }
    }

    public static void RestrictFilePermissions(string path)
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        try
        {
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }
        catch
        {
            // best-effort
        }
    }

    public static string ExportLeafChainPem(X509Certificate2 leaf, X509Certificate2Collection? chain)
    {
        var sb = new StringBuilder();
        sb.Append(leaf.ExportCertificatePem());
        sb.Append('\n');
        if (chain is not null)
        {
            foreach (var c in chain)
            {
                sb.Append(c.ExportCertificatePem());
                sb.Append('\n');
            }
        }

        return sb.ToString();
    }

    private static string PfxErrorRu(CryptographicException ex) =>
        ex.Message.Contains("password", StringComparison.OrdinalIgnoreCase)
        || ex.HResult == unchecked((int)0x80070056)
            ? "Неверный пароль PFX."
            : $"Не удалось прочитать PFX: {ex.Message}";

    private static string PemErrorRu(CryptographicException ex)
    {
        if (ex.Message.Contains("password", StringComparison.OrdinalIgnoreCase)
            || ex.Message.Contains("decrypt", StringComparison.OrdinalIgnoreCase))
        {
            return "Неверный пароль ключа PEM или ключ повреждён.";
        }

        if (ex.Message.Contains("key", StringComparison.OrdinalIgnoreCase)
            && ex.Message.Contains("match", StringComparison.OrdinalIgnoreCase))
        {
            return "Закрытый ключ не соответствует сертификату.";
        }

        return "Не удалось загрузить PEM-сертификат и ключ: " + ex.Message;
    }
}
