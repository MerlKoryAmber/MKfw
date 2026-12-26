using System.Net.Security;
using System.Reflection;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.EntityFrameworkCore;
using MkFw.Contracts;
using MkFw.Server.Agents;
using MkFw.Server.Agents.Monitoring;
using MkFw.Server.Audit;
using MkFw.Server.Auth;
using MkFw.Server.Auth.Ad;
using MkFw.Server.Components;
using MkFw.Server.Configuration;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;
using MkFw.Server.Hosting;
using MkFw.Server.Pki;
using MkFw.Server.Settings;
using MkFw.Server.Users;
using Microsoft.AspNetCore.DataProtection;

var builder = WebApplication.CreateBuilder(args);

builder.Host.UseSystemd();

// Значения по умолчанию — только в MkFwOptions (DataDir: Linux /var/lib/mkfw).
builder.Services.Configure<MkFwOptions>(builder.Configuration.GetSection(MkFwOptions.SectionName));
var mkfwOptions = builder.Configuration.GetSection(MkFwOptions.SectionName).Get<MkFwOptions>() ?? new MkFwOptions();
if (string.IsNullOrWhiteSpace(mkfwOptions.DataDir))
{
    throw new InvalidOperationException("MkFw:DataDir пуст — задайте каталог данных или уберите ключ, чтобы взять значение по умолчанию.");
}

Directory.CreateDirectory(mkfwOptions.DataDir);

var keysDir = Path.Combine(mkfwOptions.DataDir, "dp-keys");
DataProtectionKeyPermissions.Ensure(keysDir);
builder.Services.AddDataProtection()
    .PersistKeysToFileSystem(new DirectoryInfo(keysDir))
    .SetApplicationName("MkFw");

var pki = PkiBootstrap.Ensure(mkfwOptions.DataDir);
builder.Services.AddSingleton(pki);

// Сертификат панели: приоритет после старта БД — загруженный > install > встроенный.
// До миграции — install (если задан) или встроенный; битый install не валит старт.
var panelCertProvider = new PanelCertificateProvider(pki.ServerCertificate);
string? panelInstallBootstrapError = null;
if (!string.IsNullOrWhiteSpace(mkfwOptions.PanelCertificatePath))
{
    try
    {
        if (string.IsNullOrWhiteSpace(mkfwOptions.PanelCertificateKeyPath))
        {
            throw new InvalidOperationException(
                "Задан MkFw:PanelCertificatePath, но не задан MkFw:PanelCertificateKeyPath.");
        }

        var installLoaded = PanelCertificateLoader.Load(
            mkfwOptions.PanelCertificatePath,
            mkfwOptions.PanelCertificateKeyPath);
        panelCertProvider.Replace(new PanelCertificateInfo
        {
            Certificate = installLoaded.Certificate,
            Chain = installLoaded.Chain,
            Source = PanelCertSource.Install,
        });
    }
    catch (Exception ex)
    {
        // Самоблокировка панели недопустима — остаёмся на встроенном до LoadStored.
        panelInstallBootstrapError = ex.Message;
        panelCertProvider.SetInstallNotLoaded(ex.Message);
    }
}

builder.Services.AddSingleton(panelCertProvider);
builder.Services.AddScoped<IPanelCertificateService, PanelCertificateService>();

var dbPath = Path.GetFullPath(Path.Combine(mkfwOptions.DataDir, "mkfw.db"));
builder.Services.AddDbContext<MkFwDbContext>(options =>
    options.UseSqlite($"Data Source={dbPath};Cache=Shared"));

builder.Services.AddHttpContextAccessor();
builder.Services.AddSingleton<IPasswordHasher<User>, PasswordHasher<User>>();
builder.Services.AddSingleton<ISettingSecretProtector, SettingSecretProtector>();
builder.Services.AddSingleton<ILdapClient, ProtocolsLdapClient>();
builder.Services.AddSingleton<ILoginLockoutService, LoginLockoutService>();
builder.Services.AddSingleton<LoginRateLimitCache>();
builder.Services.AddSingleton<AdSessionRefreshGate>();
builder.Services.AddScoped<IAdAuthService, AdAuthService>();
builder.Services.AddScoped<IAuditService, AuditService>();
builder.Services.AddScoped<ISettingsService, SettingsService>();
builder.Services.AddScoped<IUserService, UserService>();
builder.Services.AddHostedService<AuditRetentionWorker>();

builder.Services.AddSingleton<AgentCertStatusCache>();
builder.Services.AddSingleton<LastSeenStore>();
builder.Services.AddSingleton<AgentConcurrencyGate>();
builder.Services.AddSingleton<AgentAnonymousGate>();
builder.Services.AddScoped<CloneDetector>();
builder.Services.AddSingleton<EnrollRateLimiter>();

builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    options.OnRejected = async (context, token) =>
    {
        context.HttpContext.Response.Headers.RetryAfter = "60";
        await context.HttpContext.Response.WriteAsync(
                "Слишком много попыток входа с этого адреса. Подождите минуту.", token)
            .ConfigureAwait(false);
    };
    options.AddPolicy("panel-login", httpContext =>
    {
        // Лимит только на POST /login с паролем. GET и Dev (вход без пароля) — вне лимита.
        if (!HttpMethods.IsPost(httpContext.Request.Method))
        {
            return RateLimitPartition.GetNoLimiter("login-get");
        }

        // Razor Pages: ?handler=Dev
        if (httpContext.Request.Query.TryGetValue("handler", out var handler)
            && string.Equals(handler.ToString(), "Dev", StringComparison.OrdinalIgnoreCase))
        {
            return RateLimitPartition.GetNoLimiter("login-dev");
        }

        var ip = httpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
        var cache = httpContext.RequestServices.GetService<LoginRateLimitCache>();
        var limit = cache?.GetLimit() ?? SettingRegistry.PanelLoginRatePerMinuteDefault;
        return RateLimitPartition.GetFixedWindowLimiter(
            ip,
            _ => new FixedWindowRateLimiterOptions
            {
                PermitLimit = limit,
                Window = TimeSpan.FromMinutes(1),
                QueueLimit = 0,
                AutoReplenishment = true,
            });
    });
});
builder.Services.AddSingleton<AgentCertificateIssuer>();
builder.Services.AddScoped<EnrollService>();
builder.Services.AddScoped<PollService>();
builder.Services.AddSingleton<AgentUpdatePackageService>();
builder.Services.AddScoped<AgentUpdateResultService>();
builder.Services.AddScoped<EnrollTokenService>();
builder.Services.AddSingleton<IEnrollTokenProtector, EnrollTokenProtector>();
builder.Services.AddScoped<HostApprovalService>();
builder.Services.AddScoped<AgentEnrollPackageService>();
builder.Services.AddScoped<HostAdminService>();
builder.Services.AddScoped<HostStateService>();
builder.Services.AddScoped<NetStatsService>();
builder.Services.AddScoped<MkFw.Server.Agents.Apply.HostGroupMembershipService>();
builder.Services.AddScoped<MkFw.Server.Agents.Apply.EffectiveHostConfigService>();
builder.Services.AddScoped<MkFw.Server.Agents.Apply.HostApplyService>();
builder.Services.AddScoped<MkFw.Server.Agents.Apply.HostRuleStatusService>();
builder.Services.AddScoped<MkFw.Server.Agents.Apply.HostGroupService>();
builder.Services.AddScoped<MkFw.Server.Agents.Apply.NetObjectService>();
builder.Services.AddScoped<MkFw.Server.Agents.Apply.PolicyService>();
builder.Services.AddSingleton<MkFw.Server.Agents.Apply.RolloutGate>();
builder.Services.AddSingleton<MkFw.Server.Agents.Apply.RolloutWake>();
builder.Services.AddScoped<MkFw.Server.Agents.Apply.RolloutProgressor>();
builder.Services.AddScoped<MkFw.Server.Agents.Apply.RolloutService>();
builder.Services.AddScoped<MkFw.Server.Agents.Apply.HostTagService>();
builder.Services.AddScoped<MkFw.Server.Agents.Apply.ConnectionSummaryService>();
builder.Services.AddSingleton<MkFw.Server.Agents.Apply.ConnectionMapHostContextCache>();
builder.Services.AddScoped<MkFw.Server.Agents.Apply.ConnectionMapService>();
builder.Services.AddHostedService<LastSeenFlushWorker>();
builder.Services.AddHostedService<NetStatsRetentionWorker>();
// В тестах фон выкатки и enroll-обслуживания отключён — иначе делит БД с юнит-тестами.
if (!builder.Environment.IsEnvironment("Testing"))
{
    builder.Services.AddHostedService<EnrollMaintenanceWorker>();
    builder.Services.AddHostedService<MkFw.Server.Agents.Apply.RolloutWorker>();
    builder.Services.AddHostedService<MkFw.Server.Agents.AgentAutoUpdateWorker>();
}

builder.Services
    .AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(CookieAuthConfiguration.Configure);

builder.Services.AddAuthorization(options =>
{
    options.FallbackPolicy = new AuthorizationPolicyBuilder()
        .RequireAuthenticatedUser()
        .Build();
});

builder.Services.AddCascadingAuthenticationState();
builder.Services.AddScoped<AuthenticationStateProvider, RevalidatingPanelAuthenticationStateProvider>();

builder.Services.AddRazorPages();
builder.Services.AddRazorComponents()
    .AddInteractiveServerComponents();

var isTesting = builder.Environment.IsEnvironment("Testing");
if (!isTesting)
{
    builder.WebHost.ConfigureKestrel(options =>
    {
        options.ListenAnyIP(mkfwOptions.PanelPort, listen =>
        {
            // Селектор + кэш SslStreamCertificateContext — подмена без перезапуска (см. PanelHttpsExtensions).
            listen.UsePanelCertificateHttps(panelCertProvider);
        });

        options.ListenAnyIP(mkfwOptions.AgentPort, listen =>
        {
            listen.UseHttps(https =>
            {
                https.ServerCertificate = pki.ServerCertificate;
                // AllowCertificate + всегда true на уровне Kestrel: на Windows Schannel иначе
                // рвёт handshake, если клиентский сертификат не в хранилище ОС.
                // Реальная проверка (наш CA, отзыв, срок) — в AgentMtlsMiddleware.
                https.ClientCertificateMode = ClientCertificateMode.AllowCertificate;
                https.ClientCertificateValidation = static (_, _, _) => true;
            });
        });
    });
}

var app = builder.Build();

var logger = app.Services.GetRequiredService<ILoggerFactory>().CreateLogger("Startup");
logger.LogInformation("DataDir={DataDir}; PanelPort={PanelPort}; AgentPort={AgentPort}",
    mkfwOptions.DataDir, mkfwOptions.PanelPort, mkfwOptions.AgentPort);

if (!string.IsNullOrWhiteSpace(panelInstallBootstrapError))
{
    logger.LogWarning(
        "Сертификат установки панели не загружен при bootstrap — встроенный до LoadStored: {Error}",
        panelInstallBootstrapError);
}

using (var scope = app.Services.CreateScope())
{
    var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
    db.Database.Migrate();
    db.Database.ExecuteSqlRaw("PRAGMA journal_mode=WAL;");
    await MkFw.Server.Auth.Ad.AdSettingsMigrator.MigrateAsync(db);

    var users = scope.ServiceProvider.GetRequiredService<IUserService>();
    await users.EnsureBuiltInAdminAsync();

    var certCache = scope.ServiceProvider.GetRequiredService<AgentCertStatusCache>();
    certCache.Reload(db);

    var panelCertSvc = scope.ServiceProvider.GetRequiredService<IPanelCertificateService>();
    await panelCertSvc.LoadStoredAsync();
}

var panelCertInfo = app.Services.GetRequiredService<PanelCertificateProvider>().Current;
logger.LogInformation(
    "Сертификат панели: {Source}; субъект {Subject}",
    panelCertInfo.SourceDisplayRu,
    panelCertInfo.Subject);

if (!app.Environment.IsDevelopment() && !isTesting)
{
    app.UseExceptionHandler("/Error", createScopeForErrors: true);
}

app.UseMiddleware<PortSeparationMiddleware>();
app.UseMiddleware<AgentMtlsMiddleware>();
// после mTLS: агенты и анонимные запросы считаются раздельно (аудит 1b, H4)
app.UseMiddleware<AgentConcurrencyMiddleware>();
app.UseStatusCodePagesWithReExecute("/not-found", createScopeForStatusCodePages: true);
app.UseAuthentication();
app.UseAuthorization();
app.UseRateLimiter();
app.UseMiddleware<ForcePasswordChangeMiddleware>();
app.UseAntiforgery();
// Статика (css/js) — без входа: иначе FallbackPolicy отправляет её на /login и страница входа остаётся без стилей.
app.MapStaticAssets().AllowAnonymous();

var productVersion = Assembly.GetExecutingAssembly()
    .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?
    .InformationalVersion
    ?.Split('+')[0]
    ?? Assembly.GetExecutingAssembly().GetName().Version?.ToString(3)
    ?? "0.0.0";

app.MapGet("/health", () => Results.Json(new HealthResponse
{
    Status = "ok",
    Version = productVersion,
    Component = "server",
})).AllowAnonymous();

app.MapAgentEndpoints();
app.MapAgentPackageDownloads();

app.MapRazorPages();

// Старый адрес пользователей → вкладка настроек (закладки и ссылки).
app.MapGet("/users", () => Results.Redirect("/settings?tab=users"))
    .RequireAuthorization(policy => policy.RequireRole(nameof(UserRole.Admin)));

app.MapRazorComponents<App>()
    .AddInteractiveServerRenderMode()
    .AllowAnonymous(); // авторизация — AuthorizeRouteView / [Authorize] на страницах

app.Run();

public partial class Program;
