namespace MkFw.Server.Agents.Apply;

/// <summary>Сигнал фону выкатки: не ждать интервал 5 с после «Запустить»/«Продолжить»/«Повторить».</summary>
public sealed class RolloutWake
{
    private readonly object _gate = new();
    private TaskCompletionSource _pulse = NewTcs();

    public void Pulse()
    {
        TaskCompletionSource old;
        lock (_gate)
        {
            old = _pulse;
            _pulse = NewTcs();
        }

        old.TrySetResult();
    }

    public async Task WaitAsync(TimeSpan timeout, CancellationToken ct)
    {
        Task pulse;
        lock (_gate)
        {
            pulse = _pulse.Task;
        }

        var delay = Task.Delay(timeout, ct);
        var done = await Task.WhenAny(pulse, delay).ConfigureAwait(false);
        if (done == delay)
        {
            await delay.ConfigureAwait(false);
        }
    }

    private static TaskCompletionSource NewTcs() =>
        new(TaskCreationOptions.RunContinuationsAsynchronously);
}
