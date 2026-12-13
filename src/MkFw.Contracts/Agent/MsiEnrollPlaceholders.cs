namespace MkFw.Contracts.Agent;

/// <summary>
/// Заглушки свойств MSI (WiX). Сервер подменяет их в строковом пуле; агент считает заглушку пустым значением.
/// </summary>
public static class MsiEnrollPlaceholders
{
    public const string Server = "__MKFW_SERVER__";
    public const string CaFingerprint = "__MKFW_CA_FINGERPRINT__";
    public const string Token = "__MKFW_TOKEN__";

    public static bool IsUnset(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return true;
        }

        var t = value.Trim();
        return t.Equals(Server, StringComparison.Ordinal)
               || t.Equals(CaFingerprint, StringComparison.Ordinal)
               || t.Equals(Token, StringComparison.Ordinal);
    }
}
