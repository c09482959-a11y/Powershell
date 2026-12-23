// <copyright file="PresetWorker.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Concurrency;

using Microsoft.Coyote.Actors;

/// <summary>Performs one actor-scheduled preset selection.</summary>
internal sealed class PresetWorker : Actor
{
    /// <inheritdoc />
    protected override Task OnInitializeAsync(Event initialEvent)
    {
        var work = (PresetWork)initialEvent;
        var ids = Selection.ForPreset(Catalog.LoadEmbedded(), work.Preset, 26300);
        this.SendEvent(work.Owner, new PresetResult(work.Preset, ids.ToHashSet(StringComparer.Ordinal)));
        return Task.CompletedTask;
    }
}
