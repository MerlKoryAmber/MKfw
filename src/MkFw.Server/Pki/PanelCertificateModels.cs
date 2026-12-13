using System.Security.Cryptography.X509Certificates;

namespace MkFw.Server.Pki;

public enum PanelCertSource
{
    Builtin,
    Install,
    Uploaded,
}

public sealed class PanelCertificateInfo
{
    public required X509Certificate2 Certificate { get; init; }

    public X509Certificate2Collection? Chain { get; init; }

    public required PanelCertSource Source { get; init; }

    public string? UploadedBy { get; init; }

    public DateTimeOffset? UploadedAt { get; init; }

    public string Thumbprint => Certificate.Thumbprint;

    public string Subject => Certificate.Subject;

    public string Issuer => Certificate.Issuer;

    public DateTime NotBefore => Certificate.NotBefore;

    public DateTime NotAfter => Certificate.NotAfter;

    public int DaysUntilExpiry =>
        (int)Math.Floor((Certificate.NotAfter.ToUniversalTime() - DateTime.UtcNow).TotalDays);

    public string SourceDisplayRu => Source switch
    {
        PanelCertSource.Builtin => "встроенный CA панели",
        PanelCertSource.Install => "задан при установке",
        PanelCertSource.Uploaded when UploadedBy is not null && UploadedAt is not null =>
            $"загружен в панели ({UploadedBy}, {UploadedAt.Value.ToOffset(TimeSpan.FromHours(3)):dd.MM.yyyy HH:mm} МСК)",
        PanelCertSource.Uploaded => "загружен в панели",
        _ => Source.ToString(),
    };
}

public sealed class PanelCertificateValidationResult
{
    public bool Ok { get; init; }

    public string? ErrorRu { get; init; }

    /// <summary>SAN не совпал с адресом панели — нужна явная подтверждение, не запрет.</summary>
    public bool SanMismatchWarning { get; init; }

    public string? SanWarningRu { get; init; }

    public X509Certificate2? Certificate { get; init; }

    public X509Certificate2Collection? Chain { get; init; }

    public static PanelCertificateValidationResult Fail(string errorRu) =>
        new() { Ok = false, ErrorRu = errorRu };

    public static PanelCertificateValidationResult Success(
        X509Certificate2 certificate,
        X509Certificate2Collection? chain,
        bool sanMismatch = false,
        string? sanWarningRu = null) =>
        new()
        {
            Ok = true,
            Certificate = certificate,
            Chain = chain,
            SanMismatchWarning = sanMismatch,
            SanWarningRu = sanWarningRu,
        };
}
