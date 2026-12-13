using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using MkFw.Server.Pki;

namespace MkFw.Server.Agents;

public sealed class AgentCertificateIssuer(PkiBootstrap pki)
{
    public string GetCaPem() =>
        File.ReadAllText(Path.Combine(pki.PkiDirectory, PkiBootstrap.CaCertFileName));

    public byte[] GetCaPemBytes() =>
        File.ReadAllBytes(Path.Combine(pki.PkiDirectory, PkiBootstrap.CaCertFileName));

    public string GetCaFingerprintSha256Hex()
    {
        var hash = SHA256.HashData(GetCaPemBytes());
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    public IssuedAgentCertificate IssueFromCsr(string csrPem, Guid hostId, int lifetimeDays)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(csrPem);
        if (lifetimeDays < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(lifetimeDays));
        }

        CertificateRequest csr;
        try
        {
            csr = CertificateRequest.LoadSigningRequestPem(csrPem, HashAlgorithmName.SHA256);
        }
        catch (Exception ex)
        {
            throw new AgentProtocolException("Некорректный CSR.", ex);
        }

        ValidatePublicKey(csr);

        var subject = new X500DistinguishedName($"CN=mkfw-host-{hostId:D}");
        var request = new CertificateRequest(subject, csr.PublicKey, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(
            new X509BasicConstraintsExtension(false, false, 0, critical: true));
        request.CertificateExtensions.Add(
            new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, critical: true));
        request.CertificateExtensions.Add(
            new X509EnhancedKeyUsageExtension(
                [new Oid("1.3.6.1.5.5.7.3.2")], // clientAuth
                critical: true));
        request.CertificateExtensions.Add(
            new X509SubjectKeyIdentifierExtension(request.PublicKey, critical: false));

        var now = DateTimeOffset.UtcNow;
        var notBefore = now.AddMinutes(-5);
        var notAfter = now.AddDays(lifetimeDays);
        var serial = new byte[16];
        RandomNumberGenerator.Fill(serial);
        serial[0] &= 0x7F;

        using var signed = request.Create(pki.CaCertificate, notBefore, notAfter, serial);
        var pem = ToPem(signed);
        var thumbprint = Convert.ToHexString(signed.GetCertHash(HashAlgorithmName.SHA256)).ToUpperInvariant();
        var serialHex = Convert.ToHexString(signed.SerialNumberBytes.ToArray()).ToUpperInvariant();

        return new IssuedAgentCertificate(
            Thumbprint: thumbprint,
            SerialNumber: serialHex,
            NotBeforeUtc: notBefore,
            NotAfterUtc: notAfter,
            CertificatePem: pem);
    }

    private static void ValidatePublicKey(CertificateRequest csr)
    {
        using var ecdsa = csr.PublicKey.GetECDsaPublicKey();
        if (ecdsa is not null)
        {
            if (ecdsa.KeySize < 256)
            {
                throw new AgentProtocolException("CSR: EC-ключ короче P-256.");
            }

            return;
        }

        using var rsa = csr.PublicKey.GetRSAPublicKey();
        if (rsa is not null)
        {
            if (rsa.KeySize < 2048)
            {
                throw new AgentProtocolException("CSR: RSA-ключ короче 2048 бит.");
            }

            return;
        }

        throw new AgentProtocolException("CSR: поддерживаются только EC P-256+ или RSA ≥ 2048.");
    }

    private static string ToPem(X509Certificate2 cert)
    {
        var sb = new StringBuilder();
        sb.AppendLine("-----BEGIN CERTIFICATE-----");
        sb.AppendLine(Convert.ToBase64String(cert.RawData, Base64FormattingOptions.InsertLineBreaks));
        sb.AppendLine("-----END CERTIFICATE-----");
        return sb.ToString();
    }
}

public sealed record IssuedAgentCertificate(
    string Thumbprint,
    string SerialNumber,
    DateTimeOffset NotBeforeUtc,
    DateTimeOffset NotAfterUtc,
    string CertificatePem);

public sealed class AgentProtocolException : Exception
{
    public AgentProtocolException(string message) : base(message) { }

    public AgentProtocolException(string message, Exception inner) : base(message, inner) { }

    public int StatusCode { get; init; } = StatusCodes.Status400BadRequest;

    public string? ErrorCode { get; init; }
}
