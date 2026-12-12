using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.Extensions.Options;
using MkFw.Agent.Configuration;
using MkFw.Contracts;

namespace MkFw.Agent;

public sealed class Worker(
    ILogger<Worker> logger,
    IOptions<AgentOptions> options) : BackgroundService
{
    // этап 1: интервал из ответа сервера
    private static readonly TimeSpan PollInterval = TimeSpan.FromSeconds(300);

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
    };

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var opts = options.Value;
        if (string.IsNullOrWhiteSpace(opts.ServerUrl))
        {
            logger.LogWarning("MkFwAgent:ServerUrl пуст — опрос не выполняется (заполните конфиг агента).");
            try
            {
                await Task.Delay(Timeout.Infinite, stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
            }

            return;
        }

        using var handler = CreateHandler(opts);
        using var http = new HttpClient(handler)
        {
            BaseAddress = new Uri(opts.ServerUrl.TrimEnd('/') + "/"),
            Timeout = TimeSpan.FromSeconds(30),
        };

        logger.LogInformation("Агент MK FW: опрос {Url} каждые {Seconds} с", opts.ServerUrl, PollInterval.TotalSeconds);

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                using var response = await http.GetAsync("health", stoppingToken).ConfigureAwait(false);
                var body = await response.Content.ReadAsStringAsync(stoppingToken).ConfigureAwait(false);
                if (response.IsSuccessStatusCode)
                {
                    var health = JsonSerializer.Deserialize<HealthResponse>(body, JsonOptions);
                    logger.LogInformation(
                        "health OK: status={Status} version={Version} component={Component}",
                        health?.Status,
                        health?.Version,
                        health?.Component);
                }
                else
                {
                    logger.LogWarning("health HTTP {Code}: {Body}", (int)response.StatusCode, Truncate(body));
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                logger.LogWarning(ex, "Ошибка опроса /health");
            }

            try
            {
                await Task.Delay(PollInterval, stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
        }
    }

    private static HttpClientHandler CreateHandler(AgentOptions opts)
    {
        var handler = new HttpClientHandler();

        if (!string.IsNullOrWhiteSpace(opts.TrustCaPath))
        {
            var ca = X509CertificateLoader.LoadCertificateFromFile(opts.TrustCaPath);
            handler.ServerCertificateCustomValidationCallback = (_, cert, chain, errors) =>
            {
                if (cert is null || chain is null)
                {
                    return false;
                }

                chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                chain.ChainPolicy.CustomTrustStore.Clear();
                chain.ChainPolicy.CustomTrustStore.Add(ca);
                chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                return chain.Build(cert);
            };
            return handler;
        }

        if (opts.AllowUntrustedServerForStage0)
        {
            // [RULE-EXCEPTION: этап 0] уберётся на этапе 1 (enroll + CA)
            handler.ServerCertificateCustomValidationCallback =
                static (_, _, _, _) => true;
        }
        else
        {
            handler.ServerCertificateCustomValidationCallback =
                static (_, _, _, errors) => errors == SslPolicyErrors.None;
        }

        return handler;
    }

    private static string Truncate(string value) =>
        value.Length <= 200 ? value : value[..200] + "…";
}
