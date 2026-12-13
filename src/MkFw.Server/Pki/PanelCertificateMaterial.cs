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

    /// <summary>Флаги для проверки / пробного TLS — EphemeralKeySet где поддерживается (не оставлять контейнеры).</summary>
    public static X509KeyStorageFlags ValidationKeyFlags =>
        X509KeyStorageFlags.EphemeralKeySet | X509KeyStorageFlags.Exportable;

    /// <summary>Флаги для сертификата, который пойдёт в Kestrel/SslStream.</summary>
    public static X509KeyStorageFlags DurableKeyFlags =>
        OperatingSystem.IsWindows()
            ? X509KeyStorageFlags.Exportable | X509KeyStorageFlags.UserKeySet
            : X509KeyStorageFlags.EphemeralKeySet;

    public static (X509Certificate2 Certificate, X509Certificate2Collection Chain) LoadPfx(
        byte[] pfxBytes,
        string? password,
        bool durable = true)
    {
        if (pfxBytes.Length == 0)
        {
            throw new InvalidOperationException("Файл PFX пуст.");
        }

        var flags = (durable ? DurableKeyFlags : ValidationKeyFlags) | X509KeyStorageFlags.Exportable;
        X509Certificate2Collection collection;
        try
        {
            collection = X509CertificateLoader.LoadPkcs12Collection(pfxBytes, password, flags);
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
        var durableCert = X509CertificateLoader.LoadPkcs12(
            leaf.Export(X509ContentType.Pfx, (string?)null),
            password: null,
            durable ? DurableKeyFlags : ValidationKeyFlags);
        leaf.Dispose();
        return (durableCert, chain);
    }

    public static (X509Certificate2 Certificate, X509Certificate2Collection Chain) LoadPem(
        string certPem,
        string keyPem,
        string? keyPassword,
        bool durable = true)
    {
        if (string.IsNullOrWhiteSpace(certPem))
        {
            throw new InvalidOperationException("Файл сертификата (PEM) пуст.");
        }

        if (string.IsNullOrWhiteSpace(keyPem))
        {
            throw new InvalidOperationException("Файл ключа (PEM) не указан.");
        }

        var all = new X509Certificate2Collection();
        try
        {
            all.ImportFromPem(certPem);
        }
        catch (CryptographicException ex)
        {
            throw new InvalidOperationException("Не удалось разобрать PEM-сертификаты: " + ex.Message);
        }

        if (all.Count == 0)
        {
            throw new InvalidOperationException("В файле PEM нет сертификатов.");
        }

        using var key = LoadPrivateKey(keyPem, keyPassword);
        var leafPublic = SelectLeaf(all, key)
            ?? throw new InvalidOperationException(
                "Закрытый ключ не соответствует ни одному сертификату в файле PEM.");

        X509Certificate2 withKey;
        try
        {
            withKey = AttachPrivateKey(leafPublic, key);
        }
        catch (CryptographicException ex)
        {
            throw new InvalidOperationException(PemErrorRu(ex));
        }
        catch (ArgumentException)
        {
            throw new InvalidOperationException("Закрытый ключ не соответствует сертификату.");
        }

        using (withKey)
        {
            var flags = durable ? DurableKeyFlags : ValidationKeyFlags;
            var durableCert = X509CertificateLoader.LoadPkcs12(
                withKey.Export(X509ContentType.Pfx, (string?)null),
                password: null,
                flags);

            var chain = new X509Certificate2Collection();
            foreach (var c in all)
            {
                if (!string.Equals(c.Thumbprint, durableCert.Thumbprint, StringComparison.OrdinalIgnoreCase))
                {
                    chain.Add(X509CertificateLoader.LoadCertificate(c.RawData));
                }
            }

            return (durableCert, chain);
        }
    }

    /// <summary>Сборка цепочки ExtraStore без доверия к корню — только порядок/комплектность.</summary>
    public static bool TryBuildChainOrder(
        X509Certificate2 leaf,
        X509Certificate2Collection? extras,
        out string? incompleteWarningRu)
    {
        incompleteWarningRu = null;
        var selfSigned = string.Equals(leaf.Subject, leaf.Issuer, StringComparison.Ordinal);
        using var chain = new X509Chain();
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.VerificationFlags =
            X509VerificationFlags.AllowUnknownCertificateAuthority
            | X509VerificationFlags.IgnoreRootRevocationUnknown
            | X509VerificationFlags.IgnoreCertificateAuthorityRevocationUnknown
            | X509VerificationFlags.IgnoreEndRevocationUnknown;
        if (extras is not null)
        {
            foreach (var c in extras)
            {
                chain.ChainPolicy.ExtraStore.Add(c);
            }
        }

        _ = chain.Build(leaf);
        var hasPartial = chain.ChainStatus.Any(s => s.Status == X509ChainStatusFlags.PartialChain);
        if (!selfSigned && hasPartial)
        {
            incompleteWarningRu =
                "Цепочка сертификатов неполная: в файле нет промежуточных или корневого CA. " +
                "Браузеры могут не доверять сертификату, пока корень не установлен у клиентов. Применение не запрещено.";
            return false;
        }

        return true;
    }

    public static void EnsurePkiDirectoryPermissions(string pkiDir)
    {
        Directory.CreateDirectory(pkiDir);
        if (!OperatingSystem.IsLinux() && !OperatingSystem.IsMacOS() && !OperatingSystem.IsFreeBSD())
        {
            return;
        }

        try
        {
            File.SetUnixFileMode(
                pkiDir,
                UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
        catch
        {
            // best-effort
        }
    }

    public static async Task WriteBytesAtomicAsync(string path, byte[] bytes, CancellationToken cancellationToken)
    {
        var dir = Path.GetDirectoryName(path) ?? ".";
        EnsurePkiDirectoryPermissions(dir);
        var tmp = path + ".tmp-" + Guid.NewGuid().ToString("N");
        try
        {
            await using (var fs = OpenCreateSecure(tmp))
            {
                await fs.WriteAsync(bytes, cancellationToken).ConfigureAwait(false);
            }

            RestrictFilePermissions(tmp);
            File.Move(tmp, path, overwrite: true);
            RestrictFilePermissions(path);
        }
        finally
        {
            if (File.Exists(tmp))
            {
                try { File.Delete(tmp); } catch { /* best-effort */ }
            }
        }
    }

    public static async Task WriteTextAtomicAsync(string path, string text, CancellationToken cancellationToken)
    {
        await WriteBytesAtomicAsync(path, Encoding.UTF8.GetBytes(text), cancellationToken).ConfigureAwait(false);
    }

    public static FileStream OpenCreateSecure(string path)
    {
        if (OperatingSystem.IsLinux() || OperatingSystem.IsMacOS() || OperatingSystem.IsFreeBSD())
        {
            return new FileStream(
                path,
                new FileStreamOptions
                {
                    Mode = FileMode.Create,
                    Access = FileAccess.Write,
                    Share = FileShare.None,
                    Options = FileOptions.Asynchronous,
                    UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite,
                });
        }

        return new FileStream(
            path,
            FileMode.Create,
            FileAccess.Write,
            FileShare.None,
            4096,
            FileOptions.Asynchronous);
    }

    public static void RestrictFilePermissions(string path)
    {
        if (!OperatingSystem.IsLinux() && !OperatingSystem.IsMacOS() && !OperatingSystem.IsFreeBSD())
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

    public static byte[] ExportPfx(X509Certificate2 leaf, X509Certificate2Collection? chain, string password)
    {
        var collection = new X509Certificate2Collection { leaf };
        if (chain is not null)
        {
            foreach (var c in chain)
            {
                collection.Add(c);
            }
        }

        return collection.Export(X509ContentType.Pkcs12, password)
               ?? throw new InvalidOperationException("Не удалось экспортировать PFX.");
    }

    private static X509Certificate2? SelectLeaf(X509Certificate2Collection all, AsymmetricAlgorithm key)
    {
        // Лист — сертификат, чей публичный ключ совпадает с закрытым (порядок в PEM любой).
        foreach (var c in all)
        {
            if (PublicKeyMatches(c, key))
            {
                return c;
            }
        }

        return null;
    }

    private static bool PublicKeyMatches(X509Certificate2 cert, AsymmetricAlgorithm key)
    {
        try
        {
            if (key is RSA rsaKey)
            {
                using var certRsa = cert.GetRSAPublicKey();
                if (certRsa is null)
                {
                    return false;
                }

                return certRsa.ExportSubjectPublicKeyInfo()
                    .AsSpan()
                    .SequenceEqual(rsaKey.ExportSubjectPublicKeyInfo());
            }

            if (key is ECDsa ecKey)
            {
                using var certEc = cert.GetECDsaPublicKey();
                if (certEc is null)
                {
                    return false;
                }

                return certEc.ExportSubjectPublicKeyInfo()
                    .AsSpan()
                    .SequenceEqual(ecKey.ExportSubjectPublicKeyInfo());
            }
        }
        catch (CryptographicException)
        {
            return false;
        }

        return false;
    }

    private static X509Certificate2 AttachPrivateKey(X509Certificate2 leafPublic, AsymmetricAlgorithm key)
    {
        if (key is RSA rsa)
        {
            return leafPublic.CopyWithPrivateKey(rsa);
        }

        if (key is ECDsa ecdsa)
        {
            return leafPublic.CopyWithPrivateKey(ecdsa);
        }

        throw new InvalidOperationException("Неподдерживаемый тип закрытого ключа.");
    }

    private static AsymmetricAlgorithm LoadPrivateKey(string keyPem, string? keyPassword)
    {
        try
        {
            if (keyPem.Contains("BEGIN ENCRYPTED PRIVATE KEY", StringComparison.Ordinal)
                || !string.IsNullOrEmpty(keyPassword))
            {
                try
                {
                    var rsa = RSA.Create();
                    rsa.ImportFromEncryptedPem(keyPem, keyPassword ?? string.Empty);
                    return rsa;
                }
                catch (CryptographicException)
                {
                    var ecdsa = ECDsa.Create();
                    ecdsa.ImportFromEncryptedPem(keyPem, keyPassword ?? string.Empty);
                    return ecdsa;
                }
            }

            try
            {
                var rsa = RSA.Create();
                rsa.ImportFromPem(keyPem);
                return rsa;
            }
            catch (CryptographicException)
            {
                var ecdsa = ECDsa.Create();
                ecdsa.ImportFromPem(keyPem);
                return ecdsa;
            }
        }
        catch (CryptographicException ex)
        {
            throw new InvalidOperationException(PemErrorRu(ex));
        }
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
