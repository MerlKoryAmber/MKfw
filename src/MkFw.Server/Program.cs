using System.Reflection;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.EntityFrameworkCore;
using MkFw.Contracts;
using MkFw.Server.Audit;
using MkFw.Server.Auth;
using MkFw.Server.Components;
using MkFw.Server.Configuration;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;
using MkFw.Server.Hosting;
using MkFw.Server.Pki;
using MkFw.Server.Settings;
using MkFw.Server.Users;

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

var pki = PkiBootstrap.Ensure(mkfwOptions.DataDir);
builder.Services.AddSingleton(pki);

PanelCertificateLoader? panelCert = null;
if (!string.IsNullOrWhiteSpace(mkfwOptions.PanelCertificatePath))
{
    panelCert = PanelCertificateLoader.Load(
        mkfwOptions.PanelCertificatePath,
        mkfwOptions.PanelCertificateKeyPath
            ?? throw new InvalidOperationException("Задан MkFw:PanelCertificatePath, но не задан MkFw:PanelCertificateKeyPath."));
}

var dbPath = Path.GetFullPath(Path.Combine(mkfwOptions.DataDir, "mkfw.db"));
builder.Services.AddDbContext<MkFwDbContext>(options =>
    options.UseSqlite($"Data Source={dbPath};Cache=Shared"));

builder.Services.AddHttpContextAccessor();
builder.Services.AddSingleton<IPasswordHasher<User>, PasswordHasher<User>>();
builder.Services.AddScoped<IAuditService, AuditService>();
builder.Services.AddScoped<ISettingsService, SettingsService>();
builder.Services.AddScoped<IUserService, UserService>();
builder.Services.AddHostedService<AuditRetentionWorker>();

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
            listen.UseHttps(https =>
            {
                https.ServerCertificate = panelCert?.Certificate ?? pki.ServerCertificate;
                if (panelCert is not null)
                {
                    https.ServerCertificateChain = panelCert.Chain;
                }
            });
        });

        options.ListenAnyIP(mkfwOptions.AgentPort, listen =>
        {
            listen.UseHttps(https =>
            {
                https.ServerCertificate = pki.ServerCertificate;
                https.ClientCertificateMode = ClientCertificateMode.AllowCertificate;
            });
        });
    });
}

var app = builder.Build();

var logger = app.Services.GetRequiredService<ILoggerFactory>().CreateLogger("Startup");
logger.LogInformation("DataDir={DataDir}; PanelPort={PanelPort}; AgentPort={AgentPort}",
    mkfwOptions.DataDir, mkfwOptions.PanelPort, mkfwOptions.AgentPort);
logger.LogInformation("Сертификат панели: {Source}",
    panelCert is null ? "внутренний CA MK FW" : $"свой ({panelCert.Certificate.Subject}, выдан {panelCert.Certificate.Issuer})");

using (var scope = app.Services.CreateScope())
{
    var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
    db.Database.Migrate();
    db.Database.ExecuteSqlRaw("PRAGMA journal_mode=WAL;");

    var users = scope.ServiceProvider.GetRequiredService<IUserService>();
    await users.EnsureBuiltInAdminAsync();
}

if (!app.Environment.IsDevelopment() && !isTesting)
{
    app.UseExceptionHandler("/Error", createScopeForErrors: true);
}

app.UseMiddleware<PortSeparationMiddleware>();
app.UseStatusCodePagesWithReExecute("/not-found", createScopeForStatusCodePages: true);
app.UseAuthentication();
app.UseAuthorization();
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

app.MapRazorPages();

app.MapRazorComponents<App>()
    .AddInteractiveServerRenderMode()
    .AllowAnonymous(); // авторизация — AuthorizeRouteView / [Authorize] на страницах

app.Run();

public partial class Program;
