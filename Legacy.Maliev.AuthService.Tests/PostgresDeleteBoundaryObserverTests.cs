using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace Legacy.Maliev.AuthService.Tests;

/// <summary>Checks exact passive removal instrumentation; no Docker connection is made.</summary>
public sealed class PostgresDeleteBoundaryObserverTests
{
    private static readonly Action<ILogger, string, Exception?> Delete = LoggerMessage.Define<string>(
        LogLevel.Information, default, "Delete Docker container {Id}");

    /// <summary>Only the owned identifier in the active removal window records a positive witness.</summary>
    [Fact]
    public void ExactStructuredEventInActiveWindowIsRequired()
    {
        var observer = new PostgresDeleteBoundaryObserver(NullLogger.Instance);
        var exact = new string('a', 64);
        var prefix = exact[..12];
        Delete(observer, prefix, null);
        Assert.False(observer.Seen);
        observer.Begin(exact);
        Delete(observer, new string('b', 12), null);
        observer.LogInformation("Inspect Docker container {Id}", prefix);
        observer.LogInformation("Delete Docker container {Identifier}", prefix);
        Assert.False(observer.Seen);
        Delete(observer, prefix, null);
        observer.End();
        Assert.True(observer.Seen);
    }

    /// <summary>Inexact and ended identities do not record a positive witness.</summary>
    [Fact]
    public void PrefixAloneAndClosedWindowAreUnwitnessed()
    {
        var observer = new PostgresDeleteBoundaryObserver(NullLogger.Instance);
        var exact = new string('a', 64);
        observer.Begin(exact[..12]);
        Delete(observer, exact[..12], null);
        Assert.False(observer.Seen);
        observer.Begin(exact);
        observer.End();
        Delete(observer, exact[..12], null);
        Assert.False(observer.Seen);
        Assert.Contains("delete_boundary=unwitnessed",
            CleanupFailureObserver.Format(new TaskCanceledException(), TimeSpan.FromSeconds(100), 32, CleanupFailurePhase.Remove));
    }
}
