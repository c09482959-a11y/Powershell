// <copyright file="JournalCoordinator.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Concurrency;

using Microsoft.Coyote.Actors;
using Microsoft.Coyote.Specifications;

/// <summary>Runs two operations against a single actual authenticated journal storage.</summary>
[OnEventDoAction(typeof(JournalTransitionResult), nameof(RecordAttempt))]
internal sealed class JournalCoordinator : Actor, IDisposable
{
    private JournalFixture? fixture;

    private int observed;

    private int accepted;

    private JournalAnchor? winner;

    private bool faultControl;

    /// <summary>Releases the disposable journal fixture.</summary>
    public void Dispose()
    {
        this.fixture?.Dispose();
        this.fixture = null;
    }

    /// <inheritdoc />
    protected override Task OnInitializeAsync(Event initialEvent)
    {
        this.faultControl = ((JournalStartCase)initialEvent).InjectDetectorFault;
        this.fixture = new JournalFixture();
        this.CreateActor(new JournalTransitionWorker().GetType(), new JournalTransitionWork(this.Id, this.fixture));
        this.CreateActor(new JournalTransitionWorker().GetType(), new JournalTransitionWork(this.Id, this.fixture));
        return Task.CompletedTask;
    }

    /// <summary>Records an actor transition and verifies journal invariants.</summary>
    /// <param name="received">An actor transition response.</param>
    private void RecordAttempt(Event received)
    {
        var result = (JournalTransitionResult)received;
        this.observed++;
        if (result.Accepted)
        {
            this.accepted++;
            this.winner = result.Anchor;
        }

        if (this.observed == 2)
        {
            var journalFixture = this.fixture ?? throw new InvalidOperationException("Missing journal fixture.");
            var admittedAnchor = this.winner ?? throw new InvalidOperationException("No admitted journal anchor.");
            try
            {
                Specification.Assert(this.accepted == 1, "Exactly one journal generation must be admitted.");
                Specification.Assert(
                    admittedAnchor.Generation == 2UL,
                    "Unexpected journal generation after competing transitions.");
                journalFixture.ValidateAdmitted(admittedAnchor);
                Specification.Assert(!this.faultControl, "Deliberately injected journal Coyote detector fault.");
            }
            finally
            {
                this.Dispose();
            }
        }
    }
}
