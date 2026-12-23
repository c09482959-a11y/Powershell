// <copyright file="PresetCoordinator.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Concurrency;

using Microsoft.Coyote.Actors;
using Microsoft.Coyote.Specifications;

/// <summary>Coordinates simultaneous preset selection and checks the resulting invariants.</summary>
[OnEventDoAction(typeof(PresetResult), nameof(ReceivePreset))]
internal sealed class PresetCoordinator : Actor
{
    private HashSet<string>? minimum;

    private HashSet<string>? maximal;

    private bool negative;

    /// <inheritdoc />
    protected override Task OnInitializeAsync(Event initialEvent)
    {
        this.negative = ((StartCase)initialEvent).DetectorControl;
        this.CreateActor(new PresetWorker().GetType(), new PresetWork(this.Id, Preset.Minimum));
        this.CreateActor(new PresetWorker().GetType(), new PresetWork(this.Id, Preset.Maximal));
        return Task.CompletedTask;
    }

    /// <summary>Validates combined worker results.</summary>
    /// <param name="received">The completed worker response.</param>
    private void ReceivePreset(Event received)
    {
        var result = (PresetResult)received;
        if (result.Preset == Preset.Minimum)
        {
            Specification.Assert(this.minimum is null, "Duplicate Minimum worker result.");
            this.minimum = result.Ids;
        }
        else
        {
            Specification.Assert(this.maximal is null, "Duplicate Maximal worker result.");
            this.maximal = result.Ids;
        }

        if (this.minimum is not null && this.maximal is not null)
        {
            Specification.Assert(
                this.minimum.Count == 73 && this.maximal.Count == 337 && this.minimum.IsSubsetOf(this.maximal),
                "Concurrent catalog preset selection changed.");
            Specification.Assert(!this.negative, "Deliberately injected Coyote detector negative control.");
        }
    }
}
