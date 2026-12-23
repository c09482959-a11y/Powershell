// <copyright file="JournalTransitionWorker.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Concurrency;

using Microsoft.Coyote.Actors;

/// <summary>A controlled actor attempts a legitimate original-backed phase transition.</summary>
internal sealed class JournalTransitionWorker : Actor
{
    /// <inheritdoc />
    protected override Task OnInitializeAsync(Event initialEvent)
    {
        var work = (JournalTransitionWork)initialEvent;
        bool accepted = false;
        JournalAnchor? anchor = null;
        try
        {
            anchor = work.Fixture.TryAdvance();
            accepted = true;
        }
        catch (InvalidDataException)
        {
            // The stale external anchor must fail after the other actor wins.
        }

        this.SendEvent(work.Destination, new JournalTransitionResult(accepted, anchor));
        return Task.CompletedTask;
    }
}
