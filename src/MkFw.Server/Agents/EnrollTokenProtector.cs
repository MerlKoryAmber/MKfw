using Microsoft.AspNetCore.DataProtection;

namespace MkFw.Server.Agents;

public interface IEnrollTokenProtector
{
    string Protect(string rawToken);

    string? Unprotect(string? protectedValue);

    bool CanUnprotect(string? protectedValue);
}

public sealed class EnrollTokenProtector(IDataProtectionProvider provider) : IEnrollTokenProtector
{
    public const string Purpose = "MkFw.EnrollToken.v1";
    public const string Prefix = "et:v1:";

    private readonly IDataProtector _protector = provider.CreateProtector(Purpose);

    public string Protect(string rawToken)
    {
        ArgumentException.ThrowIfNullOrEmpty(rawToken);
        return Prefix + _protector.Protect(rawToken);
    }

    public string? Unprotect(string? protectedValue)
    {
        if (string.IsNullOrWhiteSpace(protectedValue) || !protectedValue.StartsWith(Prefix, StringComparison.Ordinal))
        {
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

    public bool CanUnprotect(string? protectedValue) => Unprotect(protectedValue) is not null;
}