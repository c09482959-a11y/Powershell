// <copyright file="PreviewRow.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Desktop;

using System.ComponentModel;
using System.Runtime.CompilerServices;
using Hardening.Domain;
using Hardening.Windows;

/// <summary>Exposes a catalog control and its observations for read-only preview binding.</summary>
/// <param name="entry">The catalog entry represented by this row.</param>
/// <param name="build">The Windows build used for applicability.</param>
internal sealed class PreviewRow(CatalogEntry entry, int build) : INotifyPropertyChanged
{
    private readonly RuleQualificationResult _qualification = RuleQualificationRegistry.Inspect(entry);
    private bool _selected;
    private RegistryObservation _live = new("Not scanned", Known: false);
    private PolicyObservation _policy = new("Not scanned", Known: false);

    /// <summary>Occurs when a bound row property changes.</summary>
    public event PropertyChangedEventHandler? PropertyChanged;

    /// <summary>Gets the represented catalog entry.</summary>
    public CatalogEntry Entry { get; } = entry;

    /// <summary>Gets a value indicating whether the recorded build threshold is met.</summary>
    public bool Applicable { get; } = entry.Applicable(build);

    /// <summary>Gets a value indicating whether both applicability and independent REV005 approval permit selection.</summary>
    public bool CanSelect => this.Applicable && this._qualification.CanSelect;

    /// <summary>Gets the evidence-backed qualification status for the canonical policy.</summary>
    public string QualificationStatus => this._qualification.Status;

    /// <summary>Gets the reason the policy cannot yet be selected.</summary>
    public string ExclusionReason => this._qualification.Reason;

    /// <summary>Gets or sets a value indicating whether the applicable row is selected for preview.</summary>
    public bool Selected
    {
        get
        {
            return this._selected;
        }

        set
        {
            bool admitted = value && this.CanSelect;
            if (this._selected == admitted)
            {
                return;
            }

            this._selected = admitted;
            this.Changed();
            this.Changed(nameof(this.Desired));
            this.Changed(nameof(this.RowStatus));
        }
    }

    /// <summary>Gets the current policy display value.</summary>
    public string CurrentPolicy => this._policy.Display;

    /// <summary>Gets the live observation display value.</summary>
    public string Live => this._live.Display;

    /// <summary>Gets the desired comparison value for the selected row, or the unchanged label.</summary>
    public string Desired => this.Selected ? this.Entry.EffectiveDesired : "Unchanged";

    /// <summary>Gets the comparison status based on the available observations.</summary>
    public string RowStatus => PolicyComparison.Status(this.Entry, this.Applicable, this.Selected, this._policy.Known, this._policy.Display, this._live.Known, this._live.Display);

    /// <summary>Gets the current policy and live display values with their known-value indicators.</summary>
    internal (string Current, bool Known, string Live, bool LiveKnown) Observation => (this._policy.Display, this._policy.Known, this._live.Display, this._live.Known);

    /// <summary>Updates the policy observation and notifies dependent bindings.</summary>
    /// <param name="value">The policy observation.</param>
    public void SetPolicy(PolicyObservation value)
    {
        this._policy = value;
        this.Changed(nameof(this.CurrentPolicy));
        this.Changed(nameof(this.RowStatus));
    }

    /// <summary>Updates the live observation and notifies dependent bindings.</summary>
    /// <param name="value">The live observation.</param>
    public void SetLive(RegistryObservation value)
    {
        this._live = value;
        this.Changed(nameof(this.Live));
        this.Changed(nameof(this.RowStatus));
    }

    private void Changed([CallerMemberName] string? name = null) => this.PropertyChanged?.Invoke(this, new(name));
}
