namespace MkFw.Server.Agents.Apply;

/// <summary>Один исполнитель шага выкатки на процесс: тик и действия пользователя сериализуются.</summary>
public sealed class RolloutGate
{
    private readonly SemaphoreSlim _lock = new(1, 1);

    public async Task RunAsync(Func<CancellationToken, Task> action, CancellationToken ct)
    {
        await _lock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await action(ct).ConfigureAwait(false);
        }
        finally
        {
            _lock.Release();
        }
    }

    public async Task<T> RunAsync<T>(Func<CancellationToken, Task<T>> action, CancellationToken ct)
    {
        await _lock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            return await action(ct).ConfigureAwait(false);
        }
        finally
        {
            _lock.Release();
        }
    }
}
