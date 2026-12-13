using Microsoft.AspNetCore.DataProtection;

namespace MkFw.Server.Auth.Ad;

public interface ISettingSecretProtector
{
    string Protect(string plaintext);

    /// <summary>Расшифровать. Без префикса или битый blob — null (не принимать открытый текст).</summary>
    string? Unprotect(string? protectedValue);

    bool LooksProtected(string? value);

    /// <summary>true — значение задано, но повреждено / без префикса Data Protection.</summary>
    bool IsDamaged(string? value);
}

public sealed class SettingSecretProtector(IDataProtectionProvider provider) : ISettingSecretProtector
{
    public const string Purpose = "MkFw.Settings.Secret.v1";
    public const string Prefix = "dp:v1:";
    public const string DamagedMessageRu = "секрет повреждён — задайте заново";

    private readonly IDataProtector _protector = provider.CreateProtector(Purpose);

    public string Protect(string plaintext)
    {
        ArgumentException.ThrowIfNullOrEmpty(plaintext);
        return Prefix + _protector.Protect(plaintext);
    }

    public string? Unprotect(string? protectedValue)
    {
        if (string.IsNullOrWhiteSpace(protectedValue))
        {
            return null;
        }

        if (!protectedValue.StartsWith(Prefix, StringComparison.Ordinal))
        {
            // открытый текст / чужой формат — не принимать
            return null;
        }

        try
        {
            return _protector.Unprotect(protectedValue[Prefix.Length..]);
        }
        catch
        {
            return null;
        }
    }

    public bool LooksProtected(string? value) =>
        !string.IsNullOrWhiteSpace(value) && value.StartsWith(Prefix, StringComparison.Ordinal);

    public bool IsDamaged(string? value) =>
        !string.IsNullOrWhiteSpace(value) && !LooksProtected(value);
}
