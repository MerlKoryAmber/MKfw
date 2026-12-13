namespace MkFw.Server.Agents.Apply;

/// <summary>Один исполнитель шага выкатки на процесс: тик и действия пользователя сериализуются.</summary>
public sealed class RolloutGate
{
    private readonly SemaphoreSlim _lock = new(1, 1);

    public static readonly TimeSpan UiWaitTimeout = TimeSpan.FromSeconds(5);

    public const string BusyMessage = "Выкатка занята, повторите через несколько секунд";

    public Task RunAsync(Func<CancellationToken, Task> action, CancellationToken ct) =>
        RunAsync(action, waitTimeout: null, ct);

    public Task<T> RunAsync<T>(Func<CancellationToken, Task<T>> action, CancellationToken ct) =>
        RunAsync(action, waitTimeout: null, ct);

    /// <summary>Ожидание с таймаутом (кнопки UI) — иначе русское «занята».</summary>
    public async Task RunAsync(
        Func<CancellationToken, Task> action,
        TimeSpan? waitTimeout,
        CancellationToken ct)
    {
        await WaitAsync(waitTimeout, ct).ConfigureAwait(false);
        try
        {
            await action(ct).ConfigureAwait(false);
        }
        finally
        {
            _lock.Release();
        }
    }

    public async Task<T> RunAsync<T>(
        Func<CancellationToken, Task<T>> action,
        TimeSpan? waitTimeout,
        CancellationToken ct)
    {
        await WaitAsync(waitTimeout, ct).ConfigureAwait(false);
        try
        {
            return await action(ct).ConfigureAwait(false);
        }
        finally
        {
            _lock.Release();
        }
    }

    private async Task WaitAsync(TimeSpan? waitTimeout, CancellationToken ct)
    {
        if (waitTimeout is null)
        {
            await _lock.WaitAsync(ct).ConfigureAwait(false);
            return;
        }

        if (!await _lock.WaitAsync(waitTimeout.Value, ct).ConfigureAwait(false))
        {
            throw new InvalidOperationException(BusyMessage);
        }
    }
}
