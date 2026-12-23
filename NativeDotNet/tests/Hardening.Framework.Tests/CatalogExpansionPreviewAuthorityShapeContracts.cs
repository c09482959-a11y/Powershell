// <copyright file="CatalogExpansionPreviewAuthorityShapeContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Reflection;
using Xunit;

/// <summary>Preserves the non-authorizing instance API across analyzer fixes.</summary>
public sealed class CatalogExpansionPreviewAuthorityShapeContracts
{
    /// <summary>Preview authority flags are public, read-only, instance-level booleans.</summary>
    /// <param name="propertyName">Test input for the documented contract.</param>
    [Theory]
    [InlineData("CanApply")]
    [InlineData("CanReset")]
    public void FlagsRetainReadOnlyInstanceCompatibility(string propertyName)
    {
        PropertyInfo? member = typeof(CatalogExpansionPreview).GetProperty(
            propertyName,
            BindingFlags.Public | BindingFlags.Instance);
        Assert.NotNull(member);
        Assert.Equal(typeof(bool), member.PropertyType);
        Assert.NotNull(member.GetMethod);
        Assert.False(member.GetMethod.IsStatic);
        Assert.Null(member.SetMethod);
    }
}
