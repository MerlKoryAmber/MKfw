using MkFw.Server.Agents.Apply;
using MkFw.Server.Data.Entities;

namespace MkFw.Server.Ui;

/// <summary>
/// Модель опроса страницы выкатки: Reload обновляет Detail и поднимает RenderGeneration
/// (страница вызывает StateHasChanged). Без bUnit — тестируемый слой между БД и UI.
/// </summary>
public sealed class RolloutDetailPollModel
{
    public RolloutDetail? Detail { get; private set; }

    /// <summary>Растёт после каждого успешного Reload — сигнал «экран должен обновиться».</summary>
    public int RenderGeneration { get; private set; }

    public bool ShouldContinuePolling =>
        Detail is null
        || Detail.Status is not (RolloutStatus.Completed or RolloutStatus.Cancelled);

    public async Task ReloadAsync(Guid id, Func<Guid, Task<RolloutDetail?>> load)
    {
        Detail = await load(id).ConfigureAwait(false);
        RenderGeneration++;
    }
}
