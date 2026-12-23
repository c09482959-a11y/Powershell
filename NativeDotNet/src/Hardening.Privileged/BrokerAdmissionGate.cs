// <copyright file="BrokerAdmissionGate.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Privileged;

/// <summary>
/// Intentionally non-executable broker trust boundary. Structural validation of
/// untrusted intent is never evidence of installed binary provenance, caller identity,
/// consent, replay resistance or a qualified Windows default reset.
/// </summary>
public static class BrokerAdmissionGate
{
    private const string MandatoryBlocker = "Trusted protected installation, authenticated nonreplayable IPC, explicit UAC confirmation, managed-ID journal and independently qualified policy mappings remain unavailable; no mutation may execute.";

    /// <summary>Inspects untrusted intent without issuing an authorization or mutating policy.</summary>
    /// <param name="request">Untrusted or missing caller request.</param>
    /// <returns>A diagnostic with a permanent deny decision in this foundation revision.</returns>
    public static BrokerAdmissionResult Assess(MutationEnvelope? request)
    {
        MutationInspection inspected = MutationEnvelopeInspector.Inspect(request);
        var blockers = new List<string>(inspected.Blockers)
        {
            MandatoryBlocker,
        };
        return new(false, inspected.StructurallyValid, blockers.AsReadOnly());
    }
}
