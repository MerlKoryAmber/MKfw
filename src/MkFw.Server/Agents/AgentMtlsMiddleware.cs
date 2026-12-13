using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using MkFw.Server.Pki;

namespace MkFw.Server.Agents;

/// <summary>
/// Для /api/agent/* (кроме белого списка): клиентский сертификат нашего CA, в сроке, отпечаток в кэше.
/// В среде Testing допускается заголовок X-MkFw-Test-Client-Cert (base64 DER) — только для автотестов.
/// </summary>
public sealed class AgentMtlsMiddleware(
    RequestDelegate next,
    PkiBootstrap pki,
    AgentCertStatusCache certCache,
    IHostEnvironment env,
    IConfiguration configuration,
    IServiceScopeFactory scopeFactory,
    ILogger<AgentMtlsMiddleware> logger)
{
    public const string TestClientCertHeader = "X-MkFw-Test-Client-Cert";

    /// <summary>Флаг ставит только тестовая фабрика; одного окружения Testing мало (аудит 1b, M10).</summary>
    public const string TestHeaderFlagKey = "MkFw:TestOnlyAllowClientCertHeader";

    private static readonly PathString[] AnonymousPaths =
    [
        "/api/agent/ca",
        "/api/agent/enroll",
    ];

    public async Task InvokeAsync(HttpContext context)
    {
        var path = context.Request.Path;
        if (!path.StartsWithSegments("/api/agent"))
        {
            await next(context).ConfigureAwait(false);
            return;
        }

        if (IsAnonymousAgentPath(path))
        {
            await next(context).ConfigureAwait(false);
            return;
        }

        if (path.StartsWithSegments("/api/agent/download"))
        {
            await next(context).ConfigureAwait(false);
            return;
        }

        using var clientCert = TryPeekClientCertificate(context, env, configuration, logger);
        if (clientCert is null)
        {
            context.Response.StatusCode = StatusCodes.Status401Unauthorized;
            await context.Response.WriteAsync("Требуется клиентский сертификат агента.").ConfigureAwait(false);
            return;
        }

        if (!ValidateChainToOurCa(clientCert))
        {
            context.Response.StatusCode = StatusCodes.Status401Unauthorized;
            await context.Response.WriteAsync("Клиентский сертификат не доверен нашему CA.").ConfigureAwait(false);
            return;
        }

        var now = DateTimeOffset.UtcNow;
        if (clientCert.NotBefore.ToUniversalTime() > now || clientCert.NotAfter.ToUniversalTime() < now)
        {
            context.Response.StatusCode = StatusCodes.Status401Unauthorized;
            await context.Response.WriteAsync("Клиентский сертификат вне срока действия.").ConfigureAwait(false);
            return;
        }

        var thumb = Convert.ToHexString(clientCert.GetCertHash(HashAlgorithmName.SHA256)).ToUpperInvariant();
        if (!certCache.TryGet(thumb, out var hostId, out var pendingReplacement))
        {
            // сертификат нашего CA, но не действующий: если он заменён перерегистрацией — признак клона ВМ
            await using (var scope = scopeFactory.CreateAsyncScope())
            {
                await scope.ServiceProvider.GetRequiredService<CloneDetector>()
                    .CheckSupersededAsync(thumb, context.Connection.RemoteIpAddress?.ToString(), context.RequestAborted)
                    .ConfigureAwait(false);
            }

            context.Response.StatusCode = StatusCodes.Status403Forbidden;
            await context.Response.WriteAsync("Сертификат отозван или неизвестен.").ConfigureAwait(false);
            return;
        }

        context.Items[PollService.HostIdItemKey] = hostId;
        context.Items[PollService.CertThumbprintItemKey] = thumb;
        context.Items[HostApprovalGate.PendingReplacementItemKey] = pendingReplacement;

        if (pendingReplacement && !IsAllowedWhilePendingReplacement(path))
        {
            context.Response.StatusCode = StatusCodes.Status403Forbidden;
            await context.Response.WriteAsJsonAsync(
                    new { error = "Ожидает подтверждения администратора в панели.", code = HostApprovalGate.AwaitingApprovalCode },
                    context.RequestAborted)
                .ConfigureAwait(false);
            return;
        }

        await next(context).ConfigureAwait(false);
    }

    public static X509Certificate2? TryPeekClientCertificate(
        HttpContext context,
        IHostEnvironment env,
        IConfiguration configuration,
        ILogger? logger = null)
    {
        var fromConnection = context.Connection.ClientCertificate;
        if (fromConnection is not null)
        {
            return new X509Certificate2(fromConnection);
        }

        if (!env.IsEnvironment("Testing") || !configuration.GetValue<bool>(TestHeaderFlagKey))
        {
            return null;
        }

        if (!context.Request.Headers.TryGetValue(TestClientCertHeader, out var header)
            || string.IsNullOrWhiteSpace(header))
        {
            return null;
        }

        try
        {
            var der = Convert.FromBase64String(header.ToString());
            return X509CertificateLoader.LoadCertificate(der);
        }
        catch (Exception ex)
        {
            logger?.LogDebug(ex, "Не удалось разобрать тестовый клиентский сертификат");
            return null;
        }
    }

    private bool ValidateChainToOurCa(X509Certificate2 clientCert)
    {
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Clear();
        chain.ChainPolicy.CustomTrustStore.Add(pki.CaCertificate);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.VerificationTime = DateTime.UtcNow;
        return chain.Build(clientCert);
    }

    private static bool IsAnonymousAgentPath(PathString path)
    {
        foreach (var allowed in AnonymousPaths)
        {
            if (path.Equals(allowed, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsAllowedWhilePendingReplacement(PathString path) =>
        path.Equals("/api/agent/poll", StringComparison.OrdinalIgnoreCase)
        || path.Equals("/api/agent/renew", StringComparison.OrdinalIgnoreCase);
}
