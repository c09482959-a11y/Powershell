// <copyright file="SelectionReconciliationChecks.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Domain.Checks;

using Hardening.Domain;

/// <summary>Contains checks for selection classification, managed identifiers and prerequisite blockers.</summary>
internal static class SelectionReconciliationChecks
{
    private static readonly string[] ExpectedOrder = { "R001", "S001", "A001" };

    /// <summary>Executes the checks for selection classification, managed identifiers and prerequisite blockers.</summary>
    /// <returns>The number of completed checks.</returns>
    public static int Run()
    {
        int count = 0;
        void Check(bool ok, string label)
        {
            if (!ok)
            {
                throw new InvalidOperationException(label);
            }

            count++;
            Console.WriteLine("PASS " + label);
        }

        var catalog = Catalog.LoadEmbedded();
        var selection = new HashSet<string>(StringComparer.Ordinal) { "R001", "A001", "L001" };
        var managed = new HashSet<string>(StringComparer.Ordinal) { "R001", "S001", "L002" };
        var plan = SelectionReconciliation.Build(catalog, selection, managed, pending: false, 26300);
        Check(plan.Controls.Count == 5, "selected/managed union");
        Check(plan.Controls.Single(r => string.Equals(r.Id, "R001", StringComparison.Ordinal)).Disposition == PlannedDisposition.PreviouslyManagedSelected, "managed selected reapply");
        Check(plan.Controls.Single(r => string.Equals(r.Id, "A001", StringComparison.Ordinal)).Disposition == PlannedDisposition.NewlySelected, "new selected");
        Check(plan.Controls.Single(r => string.Equals(r.Id, "S001", StringComparison.Ordinal)).Disposition == PlannedDisposition.RestorePreviouslyManaged, "removed managed restoration");
        Check(plan.Controls.All(r => !string.Equals(r.Id, "R002", StringComparison.Ordinal)), "never-managed unselected untouched");
        Check(plan.Controls.Select(r => r.Id).Take(3).SequenceEqual(ExpectedOrder, StringComparer.Ordinal), "policy before local ordering");
        Check(SelectionReconciliation.Build(catalog, selection, managed: null, pending: false, 26300).Controls.Count == 0, "unknown baseline no guessed actions");
        Check(SelectionReconciliation.Build(catalog, selection, managed, pending: true, 26300).Blockers.Any(s => s.StartsWith("Pending", StringComparison.Ordinal)), "pending blocks new operation");
        var conflicts = SelectionReconciliation.Build(catalog, new HashSet<string>(StringComparer.Ordinal) { "R219", "R105", "R108", "C001" }, managed, pending: false, 26300);
        Check(conflicts.Blockers.Count == 5 && conflicts.Blockers.Any(s => s.StartsWith("REV005", StringComparison.Ordinal)), "legacy conflict and REV005 qualification blockers retained");
        var unsupported = catalog.First(r => r.MinBuild == 22621);
        Check(SelectionReconciliation.Build(catalog, new HashSet<string>(StringComparer.Ordinal) { unsupported.Id }, managed, pending: false, 22620).Blockers.Any(s => s.Contains("unsupported build", StringComparison.Ordinal)), "unsupported selected build");
        try
        {
            SelectionReconciliation.Build(catalog, selection, new HashSet<string>(StringComparer.Ordinal) { "R999" }, pending: false, 26300);
            throw new InvalidOperationException("Unknown baseline ID accepted");
        }
        catch (InvalidDataException)
        {
            Check(ok: true, "unknown managed ID rejected");
        }

        var duplicateCatalog = catalog.Append(catalog[0]).ToArray();
        try
        {
            SelectionReconciliation.Build(duplicateCatalog, selection, managed, pending: false, build: 26300);
            throw new InvalidOperationException("Duplicate catalog ID accepted");
        }
        catch (InvalidDataException)
        {
            Check(ok: true, label: "duplicate catalog ID rejected before reconciliation");
        }

        return count;
    }
}