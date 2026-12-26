using MkFw.Contracts.Agent;

namespace MkFw.Agent.Apply;

/// <summary>Что агент помнит о расхождениях между перезапусками и без связи.</summary>
public sealed class DriftMemory
{
    public string Action { get; set; } = DriftActions.Mark;

    public string OfflineAction { get; set; } = DriftActions.Same;

    public int CheckSeconds { get; set; } = 60;

    public string? BootId { get; set; }

    public string State { get; set; } = DriftStates.Ok;

    public string Fingerprint { get; set; } = string.Empty;

    /// <summary>Версия набора при последней сверке: сменилась — расхождение снято применением, а не само.</summary>
    public long Version { get; set; }

    public DateTimeOffset? SinceUtc { get; set; }

    public List<Event> Events { get; set; } = [];

    /// <summary>Когда событие с таким ключом отправлено в последний раз.</summary>
    public Dictionary<string, DateTimeOffset> Sent { get; set; } = [];

    public sealed class Event
    {
        public string Key { get; set; } = string.Empty;
        public string Kind { get; set; } = string.Empty;
        public DateTimeOffset FirstAtUtc { get; set; }
        public DateTimeOffset LastAtUtc { get; set; }
        public int Count { get; set; } = 1;
        public bool Offline { get; set; }
        public int Missing { get; set; }
        public int Extra { get; set; }
        public string? Detail { get; set; }

        public DriftEventDto ToDto() => new()
        {
            Kind = Kind,
            FirstAtUtc = FirstAtUtc,
            LastAtUtc = LastAtUtc,
            Count = Count,
            Offline = Offline,
            Missing = Missing,
            Extra = Extra,
            Detail = Detail,
        };
    }
}

/// <summary>drift-state.json в каталоге данных агента.</summary>
public sealed class DriftStore(string dataDir)
{
    private readonly string _path = Path.Combine(dataDir, "drift-state.json");
    private string? _saved;

    public DriftMemory Load()
    {
        try
        {
            if (File.Exists(_path) && AgentJson.DeserializeStore<DriftMemory>(File.ReadAllText(_path)) is { } memory)
            {
                memory.Events ??= [];
                memory.Sent ??= [];
                return memory;
            }
        }
        catch (Exception ex) when (ex is System.Text.Json.JsonException or IOException or UnauthorizedAccessException)
        {
            // файл не читается — начинаем с умолчаний, следующий опрос пришлёт настройки
        }

        return new DriftMemory();
    }

    public void SaveIfChanged(DriftMemory memory)
    {
        if (AgentJson.SerializeStore(memory) != _saved)
        {
            Save(memory);
        }
    }

    /// <summary>Сбой записи не мешает правилам: память остаётся в процессе, следующая сверка запишет снова.</summary>
    public void Save(DriftMemory memory)
    {
        try
        {
            Write(memory);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _saved = null;
        }
    }

    private void Write(DriftMemory memory)
    {
        var json = AgentJson.SerializeStore(memory);
        Directory.CreateDirectory(dataDir);
        var tmp = _path + ".tmp";
        using (var file = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None))
        {
            file.Write(System.Text.Encoding.UTF8.GetBytes(json));
            file.Flush(flushToDisk: true);
        }

        File.Move(tmp, _path, overwrite: true);
        _saved = json;
    }
}
