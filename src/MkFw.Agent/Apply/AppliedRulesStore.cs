namespace MkFw.Agent.Apply;

/// <summary>Учёт подтверждённого nft-набора на диске агента. Атомарная запись + .bak.</summary>
public sealed class AppliedRulesStore(string dataDir)
{
    private string PathFile => System.IO.Path.Combine(dataDir, "applied-rules.json");
    private string BakFile => System.IO.Path.Combine(dataDir, "applied-rules.json.bak");
    private string TxFile => System.IO.Path.Combine(dataDir, "apply-tx.json");

    public sealed class Snapshot
    {
        public long Version { get; set; }
        public string Hash { get; set; } = string.Empty;

        /// <summary>Подтверждённый текст nft (ADR-0005).</summary>
        public string? NftRuleset { get; set; }

        /// <summary>Эталон сверки: таблица, прочитанная сразу после записи (ADR-0009).</summary>
        public List<string> NftBaseline { get; set; } = [];

        /// <summary>Версия nft, которой прочитан эталон.</summary>
        public string? NftVersion { get; set; }

        /// <summary>Фильтры WFP в порядке срабатывания (ADR-0008).</summary>
        public List<WfpFilterSpec> WindowsFilters { get; set; } = [];

        /// <summary>Устарело (правила файрвола Windows до 0.16.0) — только чтобы узнать старый набор и снять его.</summary>
        public string? WindowsRulesJson { get; set; }

        /// <summary>Устарело (rich rules r1–4) — для одноразовой уборки.</summary>
        public List<string> ZoneRichRules { get; set; } = [];

        /// <summary>Устарело (mkfw-forward).</summary>
        public List<string> ForwardRichRules { get; set; } = [];

        /// <summary>Устарело (egress).</summary>
        public List<string> PolicyRichRules { get; set; } = [];

        public string? DefaultZone { get; set; }
        public bool ForwardPolicyPresent { get; set; }
    }

    public sealed class Transaction
    {
        public long Version { get; set; }
        public string Hash { get; set; } = string.Empty;
        public Snapshot? Previous { get; set; }
        public Snapshot? Pending { get; set; }
        public DateTimeOffset StartedAtUtc { get; set; }
        public bool Confirmed { get; set; }
    }

    public enum LoadStatus
    {
        Ok,
        Missing,
        Corrupted,
    }

    public (LoadStatus Status, Snapshot Snapshot) TryLoad()
    {
        if (!File.Exists(PathFile))
        {
            if (File.Exists(BakFile))
            {
                try
                {
                    var fromBak = AgentJson.DeserializeStore<Snapshot>(File.ReadAllText(BakFile));
                    if (fromBak is not null)
                    {
                        Normalize(fromBak);
                        return (LoadStatus.Ok, fromBak);
                    }
                }
                catch
                {
                    return (LoadStatus.Corrupted, new Snapshot());
                }
            }

            return (LoadStatus.Missing, new Snapshot());
        }

        try
        {
            var snap = AgentJson.DeserializeStore<Snapshot>(File.ReadAllText(PathFile));
            if (snap is null)
            {
                return TryBakOrCorrupted();
            }

            Normalize(snap);
            return (LoadStatus.Ok, snap);
        }
        catch
        {
            return TryBakOrCorrupted();
        }
    }

    private (LoadStatus Status, Snapshot Snapshot) TryBakOrCorrupted()
    {
        if (!File.Exists(BakFile))
        {
            return (LoadStatus.Corrupted, new Snapshot());
        }

        try
        {
            var fromBak = AgentJson.DeserializeStore<Snapshot>(File.ReadAllText(BakFile));
            if (fromBak is null)
            {
                return (LoadStatus.Corrupted, new Snapshot());
            }

            Normalize(fromBak);
            return (LoadStatus.Ok, fromBak);
        }
        catch
        {
            return (LoadStatus.Corrupted, new Snapshot());
        }
    }

    private static void Normalize(Snapshot snap)
    {
        snap.ZoneRichRules ??= [];
        snap.ForwardRichRules ??= [];
        snap.PolicyRichRules ??= [];
        snap.WindowsFilters ??= [];
        snap.NftBaseline ??= [];
    }

    /// <summary>Есть наследие rich rules / mkfw-forward.</summary>
    public static bool HasLegacyFirewalld(Snapshot snap) =>
        snap.ZoneRichRules.Count > 0
        || snap.ForwardRichRules.Count > 0
        || snap.PolicyRichRules.Count > 0
        || snap.ForwardPolicyPresent;

    /// <summary>Пустой снимок, если файла нет; повреждённый без .bak → исключение.</summary>
    public Snapshot LoadOrThrow()
    {
        var (status, snap) = TryLoad();
        if (status == LoadStatus.Corrupted)
        {
            throw new InvalidOperationException("хранилище правил повреждено");
        }

        return snap;
    }

    public Snapshot Load()
    {
        var (status, snap) = TryLoad();
        return status == LoadStatus.Corrupted ? new Snapshot() : snap;
    }

    public void Save(Snapshot snapshot)
    {
        Directory.CreateDirectory(dataDir);
        var json = AgentJson.SerializeStore(snapshot);
        var tmp = PathFile + ".tmp";
        WriteToDisk(tmp, json);
        if (File.Exists(PathFile))
        {
            File.Copy(PathFile, BakFile, overwrite: true);
        }

        File.Move(tmp, PathFile, overwrite: true);
    }

    public void Clear()
    {
        if (File.Exists(PathFile)) File.Delete(PathFile);
        if (File.Exists(BakFile)) File.Delete(BakFile);
        ClearTransaction();
    }

    public Transaction? LoadTransaction()
    {
        if (!File.Exists(TxFile)) return null;
        try
        {
            var tx = AgentJson.DeserializeStore<Transaction>(File.ReadAllText(TxFile));
            if (tx?.Previous is not null) Normalize(tx.Previous);
            if (tx?.Pending is not null) Normalize(tx.Pending);
            return tx;
        }
        catch
        {
            return null;
        }
    }

    public void SaveTransaction(Transaction tx)
    {
        Directory.CreateDirectory(dataDir);
        var json = AgentJson.SerializeStore(tx);
        var tmp = TxFile + ".tmp";
        WriteToDisk(tmp, json);
        File.Move(tmp, TxFile, overwrite: true);
    }

    /// <summary>До диска, а не до кэша: после сбоя питания файл не должен оказаться пустым.</summary>
    private static void WriteToDisk(string path, string text)
    {
        using var file = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.None);
        file.Write(System.Text.Encoding.UTF8.GetBytes(text));
        file.Flush(flushToDisk: true);
    }

    public void ClearTransaction()
    {
        if (File.Exists(TxFile)) File.Delete(TxFile);
    }

    /// <summary>Метка MK FW: комментарии nft в подтверждённом наборе.</summary>
    public IReadOnlySet<string> OwnMkFwMarkers()
    {
        var (status, snap) = TryLoad();
        if (status != LoadStatus.Ok || string.IsNullOrWhiteSpace(snap.NftRuleset))
        {
            return new HashSet<string>(StringComparer.Ordinal);
        }

        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "mkfw" };
        foreach (var line in snap.NftRuleset.Split('\n'))
        {
            var idx = line.IndexOf("comment \"mkfw:", StringComparison.OrdinalIgnoreCase);
            if (idx < 0) continue;
            var start = idx + "comment \"".Length;
            var end = line.IndexOf('"', start);
            if (end > start)
            {
                set.Add(line[start..end]);
            }
        }

        return set;
    }

    /// <summary>Устарело: тексты rich rules (уборка / совместимость тегов).</summary>
    public IReadOnlySet<string> OwnRichRuleTexts()
    {
        var (status, snap) = TryLoad();
        if (status != LoadStatus.Ok)
        {
            return new HashSet<string>(StringComparer.Ordinal);
        }

        var set = snap.ZoneRichRules.ToHashSet(StringComparer.Ordinal);
        foreach (var r in snap.ForwardRichRules)
        {
            set.Add(r);
        }

        return set;
    }

    public static Snapshot FromNft(long version, string hash, string nftRuleset) =>
        new()
        {
            Version = version,
            Hash = hash,
            NftRuleset = nftRuleset,
            ZoneRichRules = [],
            ForwardRichRules = [],
            PolicyRichRules = [],
            ForwardPolicyPresent = false,
        };

    public static Snapshot FromWindows(
        long version,
        string hash,
        List<WfpFilterSpec> filters) =>
        new()
        {
            Version = version,
            Hash = hash,
            WindowsFilters = filters,
        };
}
