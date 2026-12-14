using MkFw.Agent.Monitoring;

namespace MkFw.Agent.Update;

/// <summary>Исход шага платформенного установщика.</summary>
public readonly record struct UpdateStepResult(bool Ok, string? Error = null)
{
    public static UpdateStepResult Success { get; } = new(true);

    public static UpdateStepResult Fail(string error) => new(false, error);
}

/// <summary>Всё, что нужно платформенному установщику. Пути — только собранные агентом из проверенных версий.</summary>
public sealed record UpdateInstallPlan(
    string Format,
    string DataDir,
    string UpdatesDir,
    string OkMarkerPath,
    string NewPackagePath,
    string? RollbackPackagePath,
    int GuardMinutes,
    string? RollbackSha256 = null,
    int BootGraceMinutes = UpdateGuardScripts.DefaultBootGraceMinutes,
    string? TargetVersion = null);

/// <summary>Платформенная часть: сторож и запуск установки вне процесса службы.</summary>
public interface IUpdateInstaller
{
    /// <summary>Завести сторожа (откат, если новая версия не отметилась). Нет откатного пакета — не вызывается.</summary>
    Task<UpdateStepResult> ArmGuardAsync(UpdateInstallPlan plan, CancellationToken ct);

    /// <summary>Запустить установку вне службы и вернуться сразу (служба будет остановлена установщиком).</summary>
    Task<UpdateStepResult> StartInstallAsync(UpdateInstallPlan plan, CancellationToken ct);

    /// <summary>Снять сторожа. true — сторожа больше нет (в том числе «и не было»).</summary>
    Task<bool> DisarmGuardAsync(CancellationToken ct);
}

/// <summary>Запуск внешней команды (подменяется в тестах).</summary>
public delegate Task<(int ExitCode, string Stdout, string Stderr)> CommandRunner(
    string fileName,
    IReadOnlyList<string> arguments,
    TimeSpan timeout,
    CancellationToken ct);

public static class UpdateCommands
{
    /// <summary>Через <c>ProcessRunner</c> (ArgumentList, без оболочки), с таймаутом.</summary>
    public static CommandRunner Default { get; } = async (file, args, timeout, ct) =>
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeout);
        return await ProcessRunner.RunAsync(file, args, cts.Token).ConfigureAwait(false);
    };
}
