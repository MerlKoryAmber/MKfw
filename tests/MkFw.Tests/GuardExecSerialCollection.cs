namespace MkFw.Tests;

/// <summary>Исполнение guard.sh через Git Bash — не параллелить с другими классами (AV под нагрузкой).</summary>
[CollectionDefinition("GuardExecSerial", DisableParallelization = true)]
public sealed class GuardExecSerialCollection;
