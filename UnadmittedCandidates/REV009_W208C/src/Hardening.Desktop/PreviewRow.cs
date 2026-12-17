// <copyright file="PreviewRow.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Desktop;

using System.ComponentModel;
using System.IO;
using System.Runtime.CompilerServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using Hardening.Domain;
using Hardening.Persistence;
using Hardening.Windows;

/// <summary>Exposes a catalog control and its observations for read-only preview binding.</summary>
/// <param name="entry">The catalog entry represented by this row.</param>
/// <param name="build">The Windows build used for applicability.</param>
internal sealed class PreviewRow(CatalogEntry entry, int build) : INotifyPropertyChanged
{
    private readonly RuleQualificationResult qualification = RuleQualificationRegistry.Inspect(entry);

    /// <summary>Gets the represented catalog entry.</summary>
    public CatalogEntry Entry { get; } = entry;

    /// <summary>Gets a value indicating whether the recorded build threshold is met.</summary>
    public bool Applicable { get; } = entry.Applicable(build);

    /// <summary>Gets a value indicating whether both applicability and independent REV005 approval permit selection.</summary>
    public bool CanSelect => this.Applicable && this.qualification.CanSelect;

    /// <summary>Gets the evidence-backed qualification status for the canonical policy.</summary>
    public string QualificationStatus => this.qualification.Status;

    /// <summary>Gets the reason the policy cannot yet be selected.</summary>
    public string ExclusionReason => this.qualification.Reason;

    private bool selected;
    private RegistryObservation live = new("Not scanned", Known: false);

    /// <summary>Gets or sets a value indicating whether the applicable row is selected for preview.</summary>
    public bool Selected
    {
        get
        {
            return this.selected;
        }

        set
        {
            bool admitted = value && this.CanSelect;
            if (this.selected == admitted)
            {
                return;
            }

            this.selected = admitted;
            this.Changed();
            this.Changed(nameof(this.Desired));
            this.Changed(nameof(this.RowStatus));
        }
    }

    private PolicyObservation policy = new("Not scanned", Known: false);

    /// <summary>Gets the current policy display value.</summary>
    public string CurrentPolicy => this.policy.Display;

    /// <summary>Gets the current policy and live display values with their known-value indicators.</summary>
    internal (string Current, bool Known, string Live, bool LiveKnown) Observation => (this.policy.Display, this.policy.Known, this.live.Display, this.live.Known);

    /// <summary>Updates the policy observation and notifies dependent bindings.</summary>
    /// <param name="value">The policy observation.</param>
    public void SetPolicy(PolicyObservation value)
    {
        this.policy = value;
        this.Changed(nameof(this.CurrentPolicy));
        this.Changed(nameof(this.RowStatus));
    }

    /// <summary>Gets the live observation display value.</summary>
    public string Live => this.live.Display;

    /// <summary>Updates the live observation and notifies dependent bindings.</summary>
    /// <param name="value">The live observation.</param>
    public void SetLive(RegistryObservation value)
    {
        this.live = value;
        this.Changed(nameof(this.Live));
        this.Changed(nameof(this.RowStatus));
    }

    /// <summary>Gets the desired comparison value for the selected row, or the unchanged label.</summary>
    public string Desired => this.Selected ? this.Entry.EffectiveDesired : "Unchanged";

    /// <summary>Gets the comparison status based on the available observations.</summary>
    public string RowStatus => PolicyComparison.Status(this.Entry, this.Applicable, this.Selected, this.policy.Known, this.policy.Display, this.live.Known, this.live.Display);

    /// <summary>Occurs when a bound row property changes.</summary>
    public event PropertyChangedEventHandler? PropertyChanged;

    private void Changed([CallerMemberName] string? name = null) => this.PropertyChanged?.Invoke(this, new(name));
}
