using System.Security.Cryptography;
using System.Text;

namespace MkFw.MsiPatch;

/// <summary>
/// Детерминированные ProductCode/PackageCode (UUID v5) от токена, адреса агентов, отпечатка CA и версии.
/// UpgradeCode пакета агента не меняется.
/// </summary>
public static class MsiInstallerCodes
{
    public static readonly Guid AgentUpgradeCode = Guid.Parse("A3B7C1D2-E4F5-6789-ABCD-0123456789EF");

    /// <summary>Заглушка ProductCode в WiX (ровно 38 символов с скобками).</summary>
    public const string ProductCodePlaceholder = "{A1B2C3D4-E5F6-4789-8BCD-111111111111}";

    private static readonly Guid MkFwNamespace = Guid.Parse("8f3c2a91-6d40-4b17-9e5a-7c1d0b4e2f88");

    public static Guid PackageCode(string token, string address, string caFingerprint, string version) =>
        NameBased("package|" + Material(token, address, caFingerprint, version));

    public static Guid ProductCode(string token, string address, string caFingerprint, string version) =>
        NameBased("product|" + Material(token, address, caFingerprint, version));

    /// <summary>ProductCode шаблонного MSI (UUID v5 от версии, имя <c>template|</c>).</summary>
    public static Guid TemplateProductCode(string version) =>
        NameBased("template|" + (version ?? "").Trim());

    public static string Format(Guid id) => "{" + id.ToString("D").ToUpperInvariant() + "}";

    public static Guid NameBased(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        var ns = MkFwNamespace.ToByteArray();
        SwapEndian(ns);
        var hash = SHA1.HashData(Concat(ns, Encoding.UTF8.GetBytes(name)));
        hash[6] = (byte)((hash[6] & 0x0F) | 0x50);
        hash[8] = (byte)((hash[8] & 0x3F) | 0x80);
        var guid = new byte[16];
        Buffer.BlockCopy(hash, 0, guid, 0, 16);
        SwapEndian(guid);
        return new Guid(guid);
    }

    private static string Material(string token, string address, string caFingerprint, string version) =>
        (token ?? "") + "\n" + (address ?? "").Trim() + "\n" + (caFingerprint ?? "").Trim() + "\n" + (version ?? "").Trim();

    private static byte[] Concat(byte[] a, byte[] b)
    {
        var n = new byte[a.Length + b.Length];
        Buffer.BlockCopy(a, 0, n, 0, a.Length);
        Buffer.BlockCopy(b, 0, n, a.Length, b.Length);
        return n;
    }

    private static void SwapEndian(byte[] guid)
    {
        (guid[0], guid[3]) = (guid[3], guid[0]);
        (guid[1], guid[2]) = (guid[2], guid[1]);
        (guid[4], guid[5]) = (guid[5], guid[4]);
        (guid[6], guid[7]) = (guid[7], guid[6]);
    }
}
