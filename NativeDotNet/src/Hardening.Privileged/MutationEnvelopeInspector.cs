// <copyright file="MutationEnvelopeInspector.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Privileged;

/// <summary>Inspects an untrusted, exact-catalog operation envelope without granting authority.</summary>
public static class MutationEnvelopeInspector
{
    private const string TrustBoundaryBlocked = "Trusted installed executable, caller identity, UAC consent, nonreplayable IPC, protected managed-ID journal and Windows-default reset qualification remain unqualified; no operation may execute.";

    /// <summary>Determines whether a request has the narrow expected structural shape only.</summary>
    /// <param name="request">The untrusted request, possibly null or forged.</param>
    /// <returns>Diagnostic blockers; this result cannot authorize an operation.</returns>
    public static MutationInspection Inspect(MutationEnvelope? request)
    {
        var problems = new List<string>();
        if (request is null)
        {
            problems.Add("Missing operation request.");
            problems.Add(TrustBoundaryBlocked);
            return new(false, problems.AsReadOnly());
        }

        if (request.OperationId == Guid.Empty)
        {
            problems.Add("Missing operation correlation identity.");
        }

        if (request.Action is not ("Apply" or "Reset"))
        {
            problems.Add("Unsupported operation. Only Apply or Reset are declared.");
        }

        if (!string.Equals(request.CatalogHash, Catalog.ExpectedHash, StringComparison.Ordinal))
        {
            problems.Add("Request catalog hash does not match the embedded catalog.");
        }

        InspectControlIds(request.ControlIds, Catalog.LoadEmbedded(), problems);

        // A structurally valid, caller-controlled envelope never proves authentication,
        // authorization, trusted installation, confirmation, or recoverable originals.
        bool structure = problems.Count == 0;
        problems.Add(TrustBoundaryBlocked);
        return new(structure, problems.AsReadOnly());
    }

    private static void InspectControlIds(
        IReadOnlyList<string?>? controlIds,
        IReadOnlyList<CatalogEntry> admitted,
        List<string> problems)
    {
        int declaredCount;
        try
        {
            declaredCount = controlIds?.Count ?? 0;
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or NotSupportedException)
        {
            problems.Add("Control list could not be inspected.");
            return;
        }

        if (controlIds is null || declaredCount == 0 || declaredCount > admitted.Count)
        {
            problems.Add("Missing or oversized control set.");
            return;
        }

        int observedCount;
        try
        {
            observedCount = InspectCanonicalOrder(controlIds, admitted, problems);
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or NotSupportedException)
        {
            problems.Add("Control list could not be enumerated.");
            return;
        }

        if (observedCount == 0)
        {
            problems.Add("Missing or oversized control set.");
        }
        else if (observedCount <= admitted.Count && observedCount != declaredCount)
        {
            problems.Add("Control list count does not match enumerated controls.");
        }
    }

    private static int InspectCanonicalOrder(
        IReadOnlyList<string?> controlIds,
        IReadOnlyList<CatalogEntry> admitted,
        List<string> problems)
    {
        var indexes = admitted
            .Select((row, index) => (row.Id, index))
            .ToDictionary(row => row.Id, row => row.index, StringComparer.Ordinal);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        int priorIndex = -1;
        int observedCount = 0;
        foreach (var id in controlIds)
        {
            if (++observedCount > admitted.Count)
            {
                problems.Add("Missing or oversized control set.");
                return observedCount;
            }

            if (id is null || !indexes.TryGetValue(id, out int index))
            {
                problems.Add("Control identifier is not in the admitted catalog.");
                break;
            }

            if (!seen.Add(id))
            {
                problems.Add("Duplicate control identifier.");
                break;
            }

            if (index <= priorIndex)
            {
                problems.Add("Control identifiers must use admitted catalog order.");
                break;
            }

            priorIndex = index;
        }

        return observedCount;
    }
}
