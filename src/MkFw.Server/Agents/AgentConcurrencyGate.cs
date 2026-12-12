namespace MkFw.Server.Agents;

/// <summary>Счётчик одновременных запросов /api/agent/*; лимит — из настроек.</summary>
public class AgentConcurrencyGate
{
    private int _current;

    public bool TryEnter(int limit)
    {
        while (true)
        {
            var cur = Volatile.Read(ref _current);
            if (cur >= limit)
            {
                return false;
            }

            if (Interlocked.CompareExchange(ref _current, cur + 1, cur) == cur)
            {
                return true;
            }
        }
    }

    public void Exit() => Interlocked.Decrement(ref _current);

    public int Current => Volatile.Read(ref _current);
}

/// <summary>
/// Отдельный счётчик для запросов без сертификата (ca, install, download, enroll): анонимный клиент
/// не может занять слоты агентов (аудит 1b, H4). Лимит — десятая часть общего, не меньше 10.
/// </summary>
public sealed class AgentAnonymousGate : AgentConcurrencyGate
{
    public static int LimitFor(int agentLimit) => Math.Max(10, agentLimit / 10);
}