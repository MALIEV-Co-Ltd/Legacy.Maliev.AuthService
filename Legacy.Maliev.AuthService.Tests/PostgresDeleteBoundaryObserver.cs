using Microsoft.Extensions.Logging;

namespace Legacy.Maliev.AuthService.Tests;

// Testcontainers 4.10.0 emits this structured message after successful
// inspection and immediately before invoking the Docker DELETE API. A missing
// observation is unknown, and an observation does not prove request completion.
internal sealed class PostgresDeleteBoundaryObserver(ILogger inner) : ILogger
{
    private string? activePrefix;
    private int seen;

    public bool Seen => Volatile.Read(ref seen) == 1;

    public void Begin(string id)
    {
        if (id.Length == 64 && id.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f'))
            Volatile.Write(ref activePrefix, id[..12]);
    }

    public void End() => Volatile.Write(ref activePrefix, null);

    public IDisposable? BeginScope<TState>(TState state) where TState : notnull => inner.BeginScope(state);

    public bool IsEnabled(LogLevel logLevel) => logLevel == LogLevel.Information || inner.IsEnabled(logLevel);

    public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception,
        Func<TState, Exception?, string> formatter)
    {
        try
        {
            var prefix = Volatile.Read(ref activePrefix);
            if (prefix is not null && logLevel == LogLevel.Information &&
                state is IReadOnlyList<KeyValuePair<string, object?>> fields && fields.Count == 2 &&
                fields[0].Key == "Id" && Equals(fields[0].Value, prefix) &&
                fields[1].Key == "{OriginalFormat}" && Equals(fields[1].Value, "Delete Docker container {Id}"))
                Volatile.Write(ref seen, 1);
        }
        catch { /* Observation must not change Testcontainers behavior. */ }

        if (inner.IsEnabled(logLevel))
            inner.Log(logLevel, eventId, state, exception, formatter);
    }
}
