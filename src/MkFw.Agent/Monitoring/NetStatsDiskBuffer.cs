using System.Text;
using System.Text.Json;
using MkFw.Contracts.Agent;

namespace MkFw.Agent.Monitoring;

/// <summary>Дисковый буфер пачек netstats. Удаление строки — только после явного Ack (2xx).</summary>
public sealed class NetStatsDiskBuffer
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
    };

    private readonly string _path;
    private readonly object _gate = new();
    private int _maxBytes;

    public NetStatsDiskBuffer(string dataDir, int maxMb)
    {
        Directory.CreateDirectory(dataDir);
        _path = Path.Combine(dataDir, "netstats-buffer.jsonl");
        SetMaxMb(maxMb);
        try
        {
            AgentIdentity.RestrictFile(_path);
        }
        catch
        {
            // файл может ещё не существовать
        }
    }

    public void SetMaxMb(int maxMb)
    {
        _maxBytes = Math.Clamp(maxMb, 1, 1024) * 1024 * 1024;
    }

    public void Enqueue(IReadOnlyList<NetConnectionDto> items, long dropped, string? collectorStatus = null, string? collectorReason = null)
    {
        if (items.Count == 0 && dropped == 0 && string.IsNullOrWhiteSpace(collectorStatus))
        {
            return;
        }

        var line = JsonSerializer.Serialize(new NetStatsBatchRequest
        {
            Connections = items,
            DroppedKeys = (int)Math.Min(int.MaxValue, dropped),
            CollectorStatus = collectorStatus,
            CollectorStatusReason = collectorReason,
        }, JsonOptions) + "\n";

        lock (_gate)
        {
            File.AppendAllText(_path, line, Encoding.UTF8);
            try { AgentIdentity.RestrictFile(_path); } catch { /* */ }
            TrimLocked();
        }
    }

    public void Enqueue(NetStatsBatchRequest batch) =>
        Enqueue(batch.Connections ?? [], batch.DroppedKeys, batch.CollectorStatus, batch.CollectorStatusReason);

    /// <summary>Читает первую пачку, не удаляя. null — пусто.</summary>
    public NetStatsBatchRequest? Peek()
    {
        lock (_gate)
        {
            if (!File.Exists(_path))
            {
                return null;
            }

            foreach (var line in File.ReadLines(_path, Encoding.UTF8))
            {
                if (string.IsNullOrWhiteSpace(line))
                {
                    continue;
                }

                try
                {
                    return JsonSerializer.Deserialize<NetStatsBatchRequest>(line, JsonOptions);
                }
                catch (JsonException)
                {
                    // битая строка — удалим при Ack/Drop
                    return new NetStatsBatchRequest { Connections = [] };
                }
            }

            return null;
        }
    }

    /// <summary>Удаляет первую строку (после 2xx или отбрасывания 4xx).</summary>
    public void DequeueAck()
    {
        lock (_gate)
        {
            if (!File.Exists(_path))
            {
                return;
            }

            var lines = File.ReadAllLines(_path);
            var rest = new List<string>();
            var skipped = false;
            foreach (var line in lines)
            {
                if (!skipped && !string.IsNullOrWhiteSpace(line))
                {
                    skipped = true;
                    continue;
                }

                if (!string.IsNullOrWhiteSpace(line))
                {
                    rest.Add(line);
                }
            }

            if (rest.Count == 0)
            {
                File.Delete(_path);
            }
            else
            {
                File.WriteAllLines(_path, rest, Encoding.UTF8);
            }
        }
    }

    public void Clear()
    {
        lock (_gate)
        {
            if (File.Exists(_path))
            {
                File.Delete(_path);
            }
        }
    }

    public long FileSizeBytes
    {
        get
        {
            lock (_gate)
            {
                return File.Exists(_path) ? new FileInfo(_path).Length : 0;
            }
        }
    }

    public int PendingCount
    {
        get
        {
            lock (_gate)
            {
                if (!File.Exists(_path)) return 0;
                return File.ReadLines(_path).Count(l => !string.IsNullOrWhiteSpace(l));
            }
        }
    }

    private void TrimLocked()
    {
        if (!File.Exists(_path))
        {
            return;
        }

        var info = new FileInfo(_path);
        if (info.Length <= _maxBytes)
        {
            return;
        }

        var lines = File.ReadAllLines(_path);
        var kept = new List<string>();
        long size = 0;
        for (var i = lines.Length - 1; i >= 0; i--)
        {
            var line = lines[i];
            if (string.IsNullOrWhiteSpace(line)) continue;
            var add = Encoding.UTF8.GetByteCount(line) + 1;
            if (size + add > _maxBytes && kept.Count > 0)
            {
                break;
            }

            kept.Add(line);
            size += add;
        }

        kept.Reverse();
        File.WriteAllLines(_path, kept, Encoding.UTF8);
    }
}
