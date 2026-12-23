// <copyright file="UiEventBoundary.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Desktop;

using System.Diagnostics;

/// <summary>
/// Observes the completion of asynchronous read-only WPF event handlers.
/// Unexpected errors cannot escape an async-void callback or grant policy-write authority.
/// </summary>
internal static class UiEventBoundary
{
    private static readonly System.Runtime.CompilerServices.StrongBox<int> FailedDiagnosticDeliveries = new(0);

    /// <summary>Gets the count of failures delivering a UI notification or diagnostic trace.</summary>
    internal static int DiagnosticDeliveryFailures => Volatile.Read(ref FailedDiagnosticDeliveries.Value);

    /// <summary>Executes an asynchronous UI operation behind an observed failure boundary.</summary>
    /// <param name="operation">The operation invoked from the UI dispatcher.</param>
    /// <param name="onFailure">A minimal UI notification; errors from this callback are also contained.</param>
    internal static void Start(Func<Task> operation, Action onFailure)
    {
        _ = CompleteAsync(operation, onFailure);
    }

    private static async Task CompleteAsync(Func<Task> operation, Action onFailure)
    {
        try
        {
            await operation().ConfigureAwait(true);
        }
        catch (Exception error) when (error is not OutOfMemoryException)
        {
            // A closed window must not let a failed notification escape the event boundary.
            try
            {
                onFailure();
            }
            catch (Exception deliveryError) when (deliveryError is not OutOfMemoryException)
            {
                // Resource exhaustion is not a recoverable UI diagnostic failure.
                Interlocked.Increment(ref FailedDiagnosticDeliveries.Value);
                return;
            }

            // Do not log paths, identities, policy data or exception messages.
            try
            {
                Trace.TraceError("Read-only WPF operation failed: " + error.GetType().Name);
            }
            catch (Exception deliveryError) when (deliveryError is not OutOfMemoryException)
            {
                // Resource exhaustion is not a recoverable UI diagnostic failure.
                Interlocked.Increment(ref FailedDiagnosticDeliveries.Value);
            }
        }
    }
}
