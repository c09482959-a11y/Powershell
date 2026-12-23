// <copyright file="BrokerRequestIngress.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Privileged;

/// <summary>
/// Read-only, unauthenticated broker request ingress. This is intentionally
/// a diagnostic, not an execution, admission, consent, IPC or privilege grant.
/// </summary>
public static class BrokerRequestIngress
{
    /// <summary>
    /// Performs a bounded, timed, strict-JSON parse followed by the existing
    /// always-denying broker gate. No untrusted request can mutate host policy.
    /// </summary>
    /// <param name="source">Caller-owned untrusted bytes; never a trusted operation channel.</param>
    /// <param name="cancellationToken">Optional caller cancellation deadline.</param>
    /// <returns>An always-denying diagnostic; never a permission or token.</returns>
    public static async Task<BrokerAdmissionResult> InspectAsync(
        Stream? source,
        CancellationToken cancellationToken)
    {
        try
        {
            MutationEnvelope request = await MutationEnvelopeWireParser
                .ParseAsync(source!, cancellationToken)
                .ConfigureAwait(false);
            return BrokerAdmissionGate.Assess(request);
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException or OperationCanceledException or TimeoutException or InvalidOperationException or NotSupportedException or ArgumentException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            // Reject malformed, truncated, slow, cancelled and failed transports.
            // Never echo caller-controlled values or detailed parser errors.
            return BrokerAdmissionGate.Assess(null);
        }
    }
}
