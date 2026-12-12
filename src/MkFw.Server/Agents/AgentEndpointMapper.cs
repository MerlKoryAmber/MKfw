using System.Text.Json;
using MkFw.Contracts.Agent;
using MkFw.Contracts.Apply;
using MkFw.Server.Agents.Apply;
using MkFw.Server.Agents.Monitoring;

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
                var result = await enroll.EnrollAsync(body, ip, ct).ConfigureAwait(false);
                return Results.Json(result, JsonOptions);
            }
            catch (AgentProtocolException ex)
            {
                return Results.Json(new { error = ex.Message }, JsonOptions, statusCode: ex.StatusCode);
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
                return Results.Json(new { error = ex.Message }, JsonOptions, statusCode: ex.StatusCode);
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
                return Results.Json(new { error = ex.Message }, JsonOptions, statusCode: ex.StatusCode);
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
                return Results.Json(new { error = ex.Message }, JsonOptions, statusCode: ex.StatusCode);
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
                return Results.Json(new { error = ex.Message }, JsonOptions, statusCode: ex.StatusCode);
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

            var desired = await apply.GetDesiredAsync(hostId, ct).ConfigureAwait(false);
            if (desired is null)
            {
                return Results.NoContent();
            }

            return Results.Json(desired, JsonOptions);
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
                return Results.Json(new { error = ex.Message }, JsonOptions, statusCode: ex.StatusCode);
            }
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
                return Results.Json(new { error = ex.Message }, JsonOptions, statusCode: ex.StatusCode);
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
