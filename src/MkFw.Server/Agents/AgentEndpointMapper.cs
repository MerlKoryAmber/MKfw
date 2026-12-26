using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using MkFw.Contracts.Agent;
using MkFw.Contracts.Apply;
using MkFw.Server.Agents.Apply;
using MkFw.Server.Agents.Monitoring;
using MkFw.Server.Auth;
using MkFw.Server.Configuration;
using MkFw.Server.Data.Entities;
using MkFw.Server.Users;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace MkFw.Server.Agents;

public static class AgentEndpointMapper
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true,
        // русские сообщения об ошибках — как есть, без \uXXXX (читаются в журнале агента)
        Encoder = System.Text.Encodings.Web.JavaScriptEncoder.Create(System.Text.Unicode.UnicodeRanges.All),
    };

    public static void MapAgentEndpoints(this WebApplication app)
    {
        var group = app.MapGroup("/api/agent").AllowAnonymous();

        group.MapGet("/ca", (AgentCertificateIssuer issuer) =>
        {
            var bytes = issuer.GetCaPemBytes();
            return Results.File(bytes, "application/x-pem-file", fileDownloadName: "ca.pem");
        });

        group.MapGet("/download/{rid}.sha256", (string rid) => ServeAgentBinary(rid, sha256: true));
        group.MapGet("/download/{rid}", (string rid) => ServeAgentBinary(rid, sha256: false));

        group.MapPost("/enroll", async (
            HttpContext http,
            EnrollService enroll,
            IHostEnvironment env,
            IConfiguration configuration,
            ILoggerFactory logFactory,
            CancellationToken ct) =>
        {
            EnrollRequest? body;
            try
            {
                body = await JsonSerializer.DeserializeAsync<EnrollRequest>(http.Request.Body, JsonOptions, ct)
                    .ConfigureAwait(false);
            }
            catch (JsonException)
            {
                return Results.BadRequest(new { error = "Некорректный JSON." });
            }

            if (body is null)
            {
                return Results.BadRequest(new { error = "Пустое тело." });
            }

            try
            {
                var ip = http.Connection.RemoteIpAddress?.ToString();
                using var clientCert = AgentMtlsMiddleware.TryPeekClientCertificate(
                    http, env, configuration, logFactory.CreateLogger("enroll"));
                var result = await enroll.EnrollAsync(body, ip, clientCert, ct).ConfigureAwait(false);
                return Results.Json(result, JsonOptions);
            }
            catch (AgentProtocolException ex)
            {
                return AgentError(ex);
            }
        });

        group.MapPost("/poll", async (
            HttpContext http,
            PollService poll,
            CancellationToken ct) =>
        {
            if (!TryGetMtls(http, out var hostId, out var thumb))
            {
                return Results.Unauthorized();
            }

            PollRequest? body;
            try
            {
                body = await JsonSerializer.DeserializeAsync<PollRequest>(http.Request.Body, JsonOptions, ct)
                    .ConfigureAwait(false);
            }
            catch (JsonException)
            {
                return Results.BadRequest(new { error = "Некорректный JSON." });
            }

            if (body is null)
            {
                return Results.BadRequest(new { error = "Пустое тело." });
            }

            try
            {
                var result = await poll.PollAsync(hostId, thumb, body, ct).ConfigureAwait(false);
                return Results.Json(result, JsonOptions);
            }
            catch (AgentProtocolException ex)
            {
                return AgentError(ex);
            }
        });

        group.MapPost("/renew", async (
            HttpContext http,
            PollService poll,
            CancellationToken ct) =>
        {
            if (!TryGetMtls(http, out var hostId, out var renewThumb))
            {
                return Results.Unauthorized();
            }

            RenewRequest? body;
            try
            {
                body = await JsonSerializer.DeserializeAsync<RenewRequest>(http.Request.Body, JsonOptions, ct)
                    .ConfigureAwait(false);
            }
            catch (JsonException)
            {
                return Results.BadRequest(new { error = "Некорректный JSON." });
            }

            if (body is null)
            {
                return Results.BadRequest(new { error = "Пустое тело." });
            }

            try
            {
                var result = await poll.RenewAsync(hostId, renewThumb, body, ct).ConfigureAwait(false);
                return Results.Json(result, JsonOptions);
            }
            catch (AgentProtocolException ex)
            {
                return AgentError(ex);
            }
        });

        group.MapPost("/state", async (
            HttpContext http,
            HostStateService states,
            CancellationToken ct) =>
        {
            if (!TryGetMtls(http, out var hostId, out _))
            {
                return Results.Unauthorized();
            }

            var (body, tooLarge, badJson) = await LimitedRequestBody.ReadJsonAsync<AgentStateRequest>(
                    http.Request, HostStateService.MaxBodyBytes, JsonOptions, ct)
                .ConfigureAwait(false);
            if (tooLarge)
            {
                return Results.Json(
                    new { error = "Снимок больше 4 МБ." },
                    JsonOptions,
                    statusCode: StatusCodes.Status413PayloadTooLarge);
            }

            if (badJson)
            {
                return Results.BadRequest(new { error = "Некорректный JSON." });
            }

            if (body is null)
            {
                return Results.BadRequest(new { error = "Пустое тело." });
            }

            try
            {
                await states.AcceptAsync(hostId, body, ct).ConfigureAwait(false);
                return Results.Ok();
            }
            catch (AgentProtocolException ex)
            {
                return AgentError(ex);
            }
        });

        group.MapPost("/netstats", async (
            HttpContext http,
            NetStatsService netStats,
            CancellationToken ct) =>
        {
            if (!TryGetMtls(http, out var hostId, out _))
            {
                return Results.Unauthorized();
            }

            var (body, tooLarge, badJson) = await LimitedRequestBody.ReadJsonAsync<NetStatsBatchRequest>(
                    http.Request, NetStatsService.MaxBodyBytes, JsonOptions, ct)
                .ConfigureAwait(false);
            if (tooLarge)
            {
                return Results.Json(
                    new { error = "Пачка статистики больше 8 МБ." },
                    JsonOptions,
                    statusCode: StatusCodes.Status413PayloadTooLarge);
            }

            if (badJson)
            {
                return Results.BadRequest(new { error = "Некорректный JSON." });
            }

            if (body is null)
            {
                return Results.BadRequest(new { error = "Пустое тело." });
            }

            try
            {
                await netStats.AcceptBatchAsync(hostId, body, ct).ConfigureAwait(false);
                return Results.Ok();
            }
            catch (AgentProtocolException ex)
            {
                return AgentError(ex);
            }
        });

        group.MapGet("/desired", async (
            HttpContext http,
            HostApplyService apply,
            CancellationToken ct) =>
        {
            if (!TryGetMtls(http, out var hostId, out _))
            {
                return Results.Unauthorized();
            }

            try
            {
                var desired = await apply.GetDesiredAsync(hostId, ct).ConfigureAwait(false);
                if (desired is null)
                {
                    return Results.NoContent();
                }

                return Results.Json(desired, JsonOptions);
            }
            catch (AgentProtocolException ex)
            {
                return AgentError(ex);
            }
        });

        group.MapPost("/apply-result", async (
            HttpContext http,
            HostApplyService apply,
            CancellationToken ct) =>
        {
            if (!TryGetMtls(http, out var hostId, out _))
            {
                return Results.Unauthorized();
            }

            ApplyResultRequest? body;
            try
            {
                body = await JsonSerializer.DeserializeAsync<ApplyResultRequest>(http.Request.Body, JsonOptions, ct)
                    .ConfigureAwait(false);
            }
            catch (JsonException)
            {
                return Results.BadRequest(new { error = "Некорректный JSON." });
            }

            if (body is null)
            {
                return Results.BadRequest(new { error = "Пустое тело." });
            }

            try
            {
                await apply.AcceptApplyResultAsync(hostId, body, ct).ConfigureAwait(false);
                return Results.Ok();
            }
            catch (AgentProtocolException ex)
            {
                return AgentError(ex);
            }
        });

        group.MapPost("/drift", async (
            HttpContext http,
            HostApplyService apply,
            CancellationToken ct) =>
        {
            if (!TryGetMtls(http, out var hostId, out _))
            {
                return Results.Unauthorized();
            }

            DriftReportRequest? body;
            try
            {
                body = await JsonSerializer.DeserializeAsync<DriftReportRequest>(http.Request.Body, JsonOptions, ct)
                    .ConfigureAwait(false);
            }
            catch (JsonException)
            {
                return Results.BadRequest(new { error = "Некорректный JSON." });
            }

            if (body is null)
            {
                return Results.BadRequest(new { error = "Пустое тело." });
            }

            try
            {
                await apply.AcceptDriftAsync(hostId, body, ct).ConfigureAwait(false);
                return Results.Ok();
            }
            catch (AgentProtocolException ex)
            {
                return AgentError(ex);
            }
        });

        group.MapPost("/update-result", async (
            HttpContext http,
            AgentUpdateResultService updates,
            CancellationToken ct) =>
        {
            if (!TryGetMtls(http, out var hostId, out _))
            {
                return Results.Unauthorized();
            }

            var (body, tooLarge, badJson) = await LimitedRequestBody.ReadJsonAsync<UpdateResultRequest>(
                    http.Request, AgentUpdateResultService.MaxBodyBytes, JsonOptions, ct)
                .ConfigureAwait(false);
            if (tooLarge)
            {
                return Results.Json(
                    new { error = "Тело update-result больше 16 КБ." },
                    JsonOptions,
                    statusCode: StatusCodes.Status413PayloadTooLarge);
            }

            if (badJson)
            {
                return Results.BadRequest(new { error = "Некорректный JSON." });
            }

            if (body is null)
            {
                return Results.BadRequest(new { error = "Пустое тело." });
            }

            try
            {
                await updates.AcceptAsync(hostId, body, ct).ConfigureAwait(false);
                return Results.Ok();
            }
            catch (AgentProtocolException ex)
            {
                return AgentError(ex);
            }
        });

        group.MapGet("/update/{version}/{format}", async (
            HttpContext http,
            string version,
            string format,
            AgentUpdatePackageService packages,
            MkFw.Server.Data.MkFwDbContext db,
            CancellationToken ct) =>
        {
            if (!TryGetMtls(http, out var hostId, out _))
            {
                return Results.Unauthorized();
            }

            var host = await db.Hosts.AsNoTracking()
                .FirstOrDefaultAsync(h => h.Id == hostId, ct)
                .ConfigureAwait(false);
            if (host is null || host.IsRevoked || host.ApprovalState != ApprovalState.Approved)
            {
                return Results.Json(
                    new { error = "Хост не подтверждён или отозван.", code = "forbidden" },
                    JsonOptions,
                    statusCode: StatusCodes.Status403Forbidden);
            }

            if (!packages.TryResolve(version, format, out var path, out _, out _))
            {
                return Results.NotFound();
            }

            // Results.File выставляет Content-Length и отдаёт поток.
            return Results.File(path, "application/octet-stream", fileDownloadName: Path.GetFileName(path));
        });

        group.MapPost("/confirm", async (
            HttpContext http,
            HostApplyService apply,
            CancellationToken ct) =>
        {
            if (!TryGetMtls(http, out var hostId, out _))
            {
                return Results.Unauthorized();
            }

            ConfirmRequest? body;
            try
            {
                body = await JsonSerializer.DeserializeAsync<ConfirmRequest>(http.Request.Body, JsonOptions, ct)
                    .ConfigureAwait(false);
            }
            catch (JsonException)
            {
                return Results.BadRequest(new { error = "Некорректный JSON." });
            }

            if (body is null)
            {
                return Results.BadRequest(new { error = "Пустое тело." });
            }

            try
            {
                await apply.AcceptConfirmAsync(hostId, body, ct).ConfigureAwait(false);
                return Results.Ok();
            }
            catch (AgentProtocolException ex)
            {
                return AgentError(ex);
            }
        });
    }

    /// <summary>Скачивание пакетов агента — только панель (вход обязателен, любая роль).</summary>
    public static void MapAgentPackageDownloads(this WebApplication app)
    {
        app.MapGet("/downloads/agent/{fileName}", (string fileName) =>
            {
                if (!AgentInstallScripts.TryResolvePackageFile(fileName, out var path))
                {
                    return Results.NotFound();
                }

                var contentType = fileName.EndsWith(".sha256", StringComparison.OrdinalIgnoreCase)
                    ? "text/plain"
                    : "application/octet-stream";
                return Results.File(path, contentType, fileDownloadName: Path.GetFileName(path));
            })
            .RequireAuthorization();

        app.MapGet(
                "/downloads/agent/enroll/{tokenId:guid}/{artifact}",
                async (
                    HttpContext http,
                    Guid tokenId,
                    string artifact,
                    AgentEnrollPackageService packages,
                    IOptions<MkFwOptions> opts,
                    CancellationToken ct) =>
                {
                    var role = PanelClaims.GetRole(http.User) ?? UserRole.ReadOnly;
                    var login = http.User.Identity?.Name ?? "";
                    var sha = artifact.EndsWith(".sha256", StringComparison.OrdinalIgnoreCase);
                    var core = sha ? artifact[..^7] : artifact;
                    if (!TryParseEnrollArtifact(core, out var format))
                    {
                        return Results.NotFound();
                    }

                    http.Response.Headers.CacheControl = "no-store";
                    try
                    {
                        var (bytes, fileName) = await packages
                            .GetAsync(
                                tokenId,
                                format,
                                opts.Value.AgentPort,
                                login,
                                role,
                                auditDownload: !sha,
                                ct)
                            .ConfigureAwait(false);
                        if (sha)
                        {
                            var line = AgentEnrollPackageService.Sha256Hex(bytes) + "  " + fileName + "\n";
                            return Results.Text(line, "text/plain");
                        }

                        return Results.File(bytes, "application/octet-stream", fileDownloadName: fileName);
                    }
                    catch (PanelAccessException ex)
                    {
                        return Results.Json(new { error = ex.Message }, JsonOptions, statusCode: StatusCodes.Status403Forbidden);
                    }
                    catch (InvalidOperationException ex)
                    {
                        var log = http.RequestServices.GetRequiredService<ILoggerFactory>()
                            .CreateLogger("MkFw.Server.Agents.EnrollPackage");
                        log.LogError(ex, "Сборка пакета enroll {TokenId} {Artifact}", tokenId, artifact);
                        return Results.Json(new { error = ex.Message }, JsonOptions, statusCode: StatusCodes.Status400BadRequest);
                    }
                    catch (Exception ex)
                    {
                        var log = http.RequestServices.GetRequiredService<ILoggerFactory>()
                            .CreateLogger("MkFw.Server.Agents.EnrollPackage");
                        log.LogError(ex, "Сборка пакета enroll {TokenId} {Artifact}", tokenId, artifact);
                        return Results.Json(
                            new { error = "Не удалось собрать пакет: " + ex.Message },
                            JsonOptions,
                            statusCode: StatusCodes.Status400BadRequest);
                    }
                })
            .RequireAuthorization();
    }

    private static bool TryParseEnrollArtifact(string artifact, out EnrollPackageFormat format)
    {
        format = EnrollPackageFormat.Msi;
        return artifact.ToLowerInvariant() switch
        {
            "msi" => Set(EnrollPackageFormat.Msi, out format),
            "rpm" => Set(EnrollPackageFormat.Rpm, out format),
            "deb" => Set(EnrollPackageFormat.Deb, out format),
            _ => false,
        };

        static bool Set(EnrollPackageFormat f, out EnrollPackageFormat fmt)
        {
            fmt = f;
            return true;
        }
    }

    private static IResult AgentError(AgentProtocolException ex)
    {
        if (string.IsNullOrEmpty(ex.ErrorCode))
        {
            return Results.Json(new { error = ex.Message }, JsonOptions, statusCode: ex.StatusCode);
        }

        return Results.Json(new { error = ex.Message, code = ex.ErrorCode }, JsonOptions, statusCode: ex.StatusCode);
    }

    private static bool TryGetMtls(HttpContext http, out Guid hostId, out string thumb)
    {
        hostId = default;
        thumb = string.Empty;
        if (http.Items.TryGetValue(PollService.HostIdItemKey, out var hid) && hid is Guid g
            && http.Items.TryGetValue(PollService.CertThumbprintItemKey, out var t) && t is string s)
        {
            hostId = g;
            thumb = s;
            return true;
        }

        return false;
    }

    private static IResult ServeAgentBinary(string rid, bool sha256)
    {
        rid = rid.Trim().ToLowerInvariant();
        if (rid is not ("linux-x64" or "win-x64"))
        {
            return Results.NotFound(new { error = "Неизвестный RID (linux-x64 | win-x64)." });
        }

        var baseDir = AgentInstallScripts.AgentsRoot();
        var folder = Path.Combine(baseDir, rid);
        var fileName = rid == "win-x64" ? "mkfw-agent.exe" : "mkfw-agent";
        var path = sha256
            ? Path.Combine(folder, fileName + ".sha256")
            : Path.Combine(folder, fileName);

        if (!File.Exists(path))
        {
            return Results.NotFound(new { error = "Бинарник агента не найден на сервере. Соберите publish." });
        }

        var contentType = sha256 ? "text/plain" : "application/octet-stream";
        return Results.File(path, contentType, fileDownloadName: Path.GetFileName(path));
    }
}
