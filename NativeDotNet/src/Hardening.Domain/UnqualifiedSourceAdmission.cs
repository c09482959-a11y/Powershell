// <copyright file="UnqualifiedSourceAdmission.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Domain;

/// <summary>Immutable, fail-closed qualification marker; copied source is never admission evidence.</summary>
public sealed class UnqualifiedSourceAdmission
{
    private readonly bool denied;

    private UnqualifiedSourceAdmission(bool denied)
    {
        this.denied = denied;
    }

    /// <summary>Gets the one permanently denied source-qualification marker.</summary>
    public static UnqualifiedSourceAdmission Denied { get; } = new(denied: true);

    /// <summary>Gets a value indicating whether independently qualified authority exists; always false.</summary>
    public bool IsQualified => !this.denied;
}
