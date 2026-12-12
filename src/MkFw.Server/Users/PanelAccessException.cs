namespace MkFw.Server.Users;

public sealed class PanelAccessException : Exception
{
    public PanelAccessException(string message) : base(message)
    {
    }
}
