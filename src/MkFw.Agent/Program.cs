using MkFw.Agent;
using MkFw.Agent.Configuration;

if (args.Length > 0 && string.Equals(args[0], "configure", StringComparison.OrdinalIgnoreCase))
{
    return await ConfigureCommand.RunAsync(args.AsSpan(1).ToArray()).ConfigureAwait(false);
}

if (args.Length > 0 && string.Equals(args[0], "selfcheck", StringComparison.OrdinalIgnoreCase))
{
    return AgentSelfCheck.Run(args.AsSpan(1).ToArray());
}

if (args.Length > 0 && string.Equals(args[0], "cleanup", StringComparison.OrdinalIgnoreCase))
{
    return CleanupCommand.Run();
}

var builder = Host.CreateApplicationBuilder(args);

var configPath = AgentPaths.ResolveConfigPath();
if (File.Exists(configPath))
{
    builder.Configuration.AddJsonFile(configPath, optional: true, reloadOnChange: false);
}

builder.Services.AddWindowsService(options =>
{
    options.ServiceName = "mkfw-agent";
});
builder.Services.AddSystemd();

if (OperatingSystem.IsWindows())
{
#pragma warning disable CA1416
    builder.Logging.AddEventLog(settings =>
    {
        settings.SourceName = "MKFW Agent";
    });
#pragma warning restore CA1416
}

builder.Services.Configure<AgentOptions>(builder.Configuration.GetSection(AgentOptions.SectionName));
builder.Services.AddHostedService<Worker>();

var host = builder.Build();
host.Run();
return 0;
