// <copyright file="ReadOnlyMicrosoftBaselineRegistryObserver.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Collections.ObjectModel;
using System.Security.Cryptography;
using System.Text;

/// <summary>
/// Read-only, catalog-bound Microsoft baseline source observation. Never permits arbitrary
/// source ZIP paths or unqualified source identities to drive live registry queries.
/// </summary>
public static class ReadOnlyMicrosoftBaselineRegistryObserver
{
    private const int MaximumRules = 20000;

    /// <summary>
    /// Reads only Computer-scope, exact, unique, canonical catalog Registry entries using
    /// the previously qualified 64-bit Windows registry reader (no User-profile reads).
    /// </summary>
    /// <param name="ledger">Untrusted ledger input for the bounded, read-only admission or source-inspection operation.</param>
    /// <returns>The bounded read-only result; no Windows policy or persistence authority is granted.</returns>
    public static MicrosoftBaselineRegistryObservation ObserveComputer(
        MicrosoftBaselineRuleLedger ledger)
    {
        return Assess(ledger, RegistryReader.Observe, Environment.OSVersion.Version.Build, "CurrentProcessRegistry64ReadOnly");
    }

    /// <summary>
    /// Test-only/offline comparison of supplied evidence; cannot assert a real Windows read
    /// or host compliance and never acquires Apply authority.
    /// </summary>
    /// <param name="ledger">Untrusted ledger input for the bounded, read-only admission or source-inspection operation.</param>
    /// <param name="suppliedObservations">Untrusted suppliedObservations input for the bounded, read-only admission or source-inspection operation.</param>
    /// <param name="build">Untrusted build input for the bounded, read-only admission or source-inspection operation.</param>
    /// <returns>The bounded read-only result; no Windows policy or persistence authority is granted.</returns>
    public static MicrosoftBaselineRegistryObservation AssessOffline(
        MicrosoftBaselineRuleLedger ledger,
        IReadOnlyDictionary<string, RegistryObservation> suppliedObservations,
        int build)
    {
        ArgumentNullException.ThrowIfNull(suppliedObservations);
        return Assess(ledger, control => suppliedObservations.TryGetValue(control.Id, out RegistryObservation? value) ? value : new("No trusted observation", Known: false), build, "OfflineProvidedEvidenceNotHostMeasurement");
    }

    private static MicrosoftBaselineRegistryObservation Assess(
        MicrosoftBaselineRuleLedger ledger,
        Func<CatalogEntry, RegistryObservation> read,
        int build,
        string origin)
    {
        ArgumentNullException.ThrowIfNull(ledger);
        if (ledger.Rules.Count is < 1 or > MaximumRules ||
            ledger.ArchiveSha256 is not { Length: 64 } ||
            !ledger.ArchiveSha256.All(Uri.IsHexDigit) ||
            ledger.MayApply || ledger.SourceIndependentlyVerified ||
            ledger.EffectiveHostComplianceMeasured)
        {
            throw new InvalidDataException("Unqualified, unbounded or unauthorized GPO ledger.");
        }

        // Bind every permitted read to the same immutable control records as RegistryReader.
        var admitted = Catalog.LoadEmbedded()
            .Where(x => string.Equals(x.Kind, "Registry", StringComparison.Ordinal))
            .ToDictionary(x => x.Id, StringComparer.Ordinal);
        var countByIdentity = ledger.Rules
            .GroupBy(x => x.StableIdentity, StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => g.Count(), StringComparer.Ordinal);
        var countById = ledger.Rules
            .Where(x => !string.IsNullOrEmpty(x.TentativeCatalogId))
            .GroupBy(x => x.TentativeCatalogId!, StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => g.Count(), StringComparer.Ordinal);

        var result = new List<MicrosoftBaselineRegistryObservationRow>(ledger.Rules.Count);
        foreach (MicrosoftBaselineSourceRule source in ledger.Rules)
        {
            result.Add(AssessRule(source, admitted, countByIdentity, countById, read, build));
        }

        if (result.Count != ledger.Rules.Count)
        {
            throw new InvalidDataException("Read-only GPO observation lost source records.");
        }

        return new(ledger.ArchiveSha256, ledger.ClaimedRelease, origin, build, new ReadOnlyCollection<MicrosoftBaselineRegistryObservationRow>(result));
    }

    /// <summary>Classifies one copied GPO candidate; all live reads remain catalog-bound and read-only.</summary>
    private static MicrosoftBaselineRegistryObservationRow AssessRule(
        MicrosoftBaselineSourceRule source,
        Dictionary<string, CatalogEntry> admitted,
        Dictionary<string, int> countByIdentity,
        Dictionary<string, int> countById,
        Func<CatalogEntry, RegistryObservation> read,
        int build)
    {
        string status;
        bool readAttempted = false;
        string? observedSha256 = null;
        if (!string.Equals(source.Format, "Registry.pol", StringComparison.Ordinal) || source.IsSourceMetadata)
        {
            status = "NonRegistrySourceNotObserved";
        }
        else if (!string.Equals(source.Scope, "Computer", StringComparison.Ordinal))
        {
            status = "NonComputerScopeNotObserved";
        }
        else if (!string.Equals(source.CandidateDisposition, "ExactTypedCandidate", StringComparison.Ordinal) ||
            string.IsNullOrEmpty(source.TentativeCatalogId))
        {
            status = "UnmappedOrUnqualifiedSourceNotObserved";
        }
        else if (countByIdentity[source.StableIdentity] != 1 ||
                 countById[source.TentativeCatalogId] != 1)
        {
            status = "AmbiguousMultipleGpoOriginsNotObserved";
        }
        else if (!admitted.TryGetValue(source.TentativeCatalogId, out CatalogEntry? control) ||
            !string.Equals(control.Scope, "Computer", StringComparison.Ordinal) ||
            !string.Equals(source.OriginalIdentity, control.Key + "/" + control.Name, StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(source.Value, control.Value.StartsWith("DWORD:", StringComparison.Ordinal) ? "4:" + control.Value : "1:" + control.Value, StringComparison.Ordinal))
        {
            status = "UnadmittedCatalogBindingNotObserved";
        }
        else if (!control.Applicable(build))
        {
            status = "CatalogMinimumBuildNotMet";
        }
        else
        {
            (status, observedSha256) = ClassifyObservedRegistry(read(control), control);
            readAttempted = true;
        }

        return new(source.StableIdentity, source.ArchiveMember, source.GpoId, source.Scope, source.TentativeCatalogId, source.CandidateDisposition, status, readAttempted, observedSha256);
    }

    /// <summary>Hashes only the non-sensitive representation of a catalog-bound registry read.</summary>
    private static (string Status, string? Sha256) ClassifyObservedRegistry(
        RegistryObservation observed,
        CatalogEntry control)
    {
        if (!observed.Known || observed.Display is null)
        {
            return ("ObservedUnknown", null);
        }

        if (string.Equals(observed.Display, "Not present", StringComparison.Ordinal))
        {
            return ("ObservedNotPresent", null);
        }

        string sha256 = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(observed.Display)));
        return (string.Equals(observed.Display, control.Value, StringComparison.Ordinal)
            ? "ObservedMatchesUnapprovedSourceCandidate"
            : "ObservedDiffersFromUnapprovedSourceCandidate", sha256);
    }
}
