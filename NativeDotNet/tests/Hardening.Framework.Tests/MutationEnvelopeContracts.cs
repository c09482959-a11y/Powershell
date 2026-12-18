// <copyright file="MutationEnvelopeContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;

/// <summary>Adversarial inspection contracts that never invoke a privileged policy adapter.</summary>
public sealed class MutationEnvelopeContracts
{
    private static readonly string[] AdmittedIds = Catalog.LoadEmbedded().Take(2).Select(row => row.Id).ToArray();
    private static readonly string[] ExpectedEnvelopeMembers = ["Action", "CatalogHash", "ControlIds", "OperationId"];
    private static readonly string[] ForgedControlIds = ["NOPE"];

    /// <summary>Checks that even well-formed Apply intent cannot authorize a write.</summary>
    [Fact]
    public void ValidApplyIntentCannotGrantExecution()
    {
        var outcome = MutationEnvelopeInspector.Inspect(Valid("Apply"));
        Assert.True(outcome.StructurallyValid);
        Assert.Single(outcome.Blockers);
        Assert.Contains("no operation may execute", outcome.Blockers[0], StringComparison.Ordinal);
    }

    /// <summary>Checks that Reset intent never bypasses managed journal and Windows-default qualification gates.</summary>
    [Fact]
    public void ValidResetIntentAlsoRemainsBlocked()
    {
        var outcome = MutationEnvelopeInspector.Inspect(Valid("Reset"));
        Assert.True(outcome.StructurallyValid);
        Assert.Single(outcome.Blockers);
        Assert.Contains("Windows-default reset qualification", outcome.Blockers[0], StringComparison.Ordinal);
    }

    /// <summary>Rejects a missing envelope without throwing away the authority blocker.</summary>
    [Fact]
    public void NullEnvelopeIsRejected()
    {
        var outcome = MutationEnvelopeInspector.Inspect(null);
        Assert.False(outcome.StructurallyValid);
        Assert.Equal(2, outcome.Blockers.Count);
    }

    /// <summary>Rejects a forged or missing correlation ID.</summary>
    [Fact]
    public void EmptyOperationIdIsRejected()
    {
        var outcome = MutationEnvelopeInspector.Inspect(Valid("Apply") with { OperationId = Guid.Empty });
        Assert.False(outcome.StructurallyValid);
        Assert.Contains(outcome.Blockers, item => item.Contains("correlation", StringComparison.Ordinal));
    }

    /// <summary>Rejects a request that claims a different catalog or casing.</summary>
    /// <param name="candidate">The untrusted caller-supplied digest.</param>
    [Theory]
    [InlineData("")]
    [InlineData(null)]
    [InlineData("2072A5B4A00838D8CDAFCAA5694EDB03925450E13F284CEADCF4742E832CFE88")]
    public void CatalogBindingMustMatchExactHash(string? candidate)
    {
        var outcome = MutationEnvelopeInspector.Inspect(Valid("Apply") with { CatalogHash = candidate });
        Assert.False(outcome.StructurallyValid);
        Assert.Contains(outcome.Blockers, item => item.Contains("catalog hash", StringComparison.Ordinal));
    }

    /// <summary>Rejects malformed actions rather than forwarding commands to privileged execution.</summary>
    /// <param name="name">An untrusted operation name.</param>
    [Theory]
    [InlineData("")]
    [InlineData(null)]
    [InlineData("apply")]
    [InlineData("Run")]
    [InlineData("powershell.exe -Command")]
    [InlineData("Restore")]
    [InlineData("Restore;Apply")]
    public void OnlyExactlyNamedActionsHaveValidShape(string? name)
    {
        var result = MutationEnvelopeInspector.Inspect(Valid(name));
        Assert.False(result.StructurallyValid);
    }

    /// <summary>Rejects null, missing and oversized control sets.</summary>
    [Fact]
    public void InvalidControlPopulationsAreRejected()
    {
        foreach (var ids in new IReadOnlyList<string>?[] { null, Array.Empty<string>(), Enumerable.Repeat(AdmittedIds[0], 343).ToArray() })
        {
            var response = MutationEnvelopeInspector.Inspect(Valid("Apply") with { ControlIds = ids });
            Assert.False(response.StructurallyValid);
        }
    }

    /// <summary>A request larger than the admitted catalog is rejected with a size-specific blocker.</summary>
    [Fact]
    public void MoreThanAdmittedCatalogControlIdsFailStructuralBounds()
    {
        var oversized = Enumerable.Repeat(AdmittedIds[0], Catalog.LoadEmbedded().Count + 1).ToArray();
        var response = MutationEnvelopeInspector.Inspect(Valid("Apply") with { ControlIds = oversized });
        Assert.False(response.StructurallyValid);
        Assert.Contains(response.Blockers, item => item.Contains("oversized control", StringComparison.Ordinal));
    }

    /// <summary>Rejects an ID not present in the admitted catalog.</summary>
    [Fact]
    public void ForgedControlIdentityIsRejected()
    {
        var result = MutationEnvelopeInspector.Inspect(Valid("Apply") with { ControlIds = ForgedControlIds });
        Assert.False(result.StructurallyValid);
        Assert.Contains(result.Blockers, item => item.Contains("not in the admitted catalog", StringComparison.Ordinal));
    }

    /// <summary>Rejects duplicate controls even when both are valid catalog entries.</summary>
    [Fact]
    public void DuplicateControlIsRejected()
    {
        var result = MutationEnvelopeInspector.Inspect(Valid("Apply") with { ControlIds = [AdmittedIds[0], AdmittedIds[0]] });
        Assert.False(result.StructurallyValid);
    }

    /// <summary>Rejects out-of-order controls to forbid ambiguous reordering and mutation.</summary>
    [Fact]
    public void ReorderedControlsAreRejected()
    {
        var result = MutationEnvelopeInspector.Inspect(Valid("Apply") with { ControlIds = AdmittedIds.Reverse().ToArray() });
        Assert.False(result.StructurallyValid);
        Assert.Contains(result.Blockers, item => item.Contains("catalog order", StringComparison.Ordinal));
    }

    /// <summary>Validates that the envelope does not expose arbitrary values or command execution.</summary>
    [Fact]
    public void EnvelopeCannotSpecifyPolicyOverridesOrExecutables()
    {
        var members = typeof(MutationEnvelope).GetProperties().Select(item => item.Name).Order(StringComparer.Ordinal).ToArray();
        Assert.Equal(ExpectedEnvelopeMembers, members);
        var methods = typeof(MutationEnvelopeInspector).GetMethods(System.Reflection.BindingFlags.DeclaredOnly | System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.Static);
        Assert.Single(methods);
        Assert.Equal(nameof(MutationEnvelopeInspector.Inspect), methods[0].Name);
    }

    /// <summary>Caller mutation after inspection cannot create a trusted executable result.</summary>
    [Fact]
    public void InspectionNeverReturnsAnExecutionPlan()
    {
        var ids = AdmittedIds.ToList();
        var result = MutationEnvelopeInspector.Inspect(Valid("Apply") with { ControlIds = ids });
        ids.Clear();
        Assert.True(result.StructurallyValid);
        Assert.Single(result.Blockers);
        Assert.DoesNotContain(typeof(MutationInspection).GetProperties(), item => item.Name is "CanExecute" or "IsAuthorized" or "Token");
    }

    private static MutationEnvelope Valid(string? operation) =>
        new(Guid.NewGuid(), operation, Catalog.ExpectedHash, AdmittedIds);
}
