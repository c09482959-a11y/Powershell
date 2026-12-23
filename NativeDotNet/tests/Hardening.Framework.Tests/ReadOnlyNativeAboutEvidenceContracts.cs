// <copyright file="ReadOnlyNativeAboutEvidenceContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Reflection;
using System.Runtime.InteropServices;
using Xunit;

/// <summary>Native About actual process and original catalog provenance contracts.</summary>
public sealed class ReadOnlyNativeAboutEvidenceContracts
{
    /// <summary>Assembly identity comes from the running entry process.</summary>
    [Fact]
    public void EntryAssemblyIdentityIsReal()
    {
        string expected = Assembly.GetEntryAssembly()?.GetName().Name ?? "Unknown (entry assembly unavailable)";
        string found = ReadOnlyNativeAboutEvidence.Read(Catalog.LoadEmbedded())[0];
        Assert.Contains(expected, found, StringComparison.Ordinal);
        Assert.Contains("not publisher-authenticated", found, StringComparison.Ordinal);
    }

    /// <summary>The reported assembly version is not an invented product release.</summary>
    [Fact]
    public void AssemblyVersionIsObserved()
    {
        string expected = Assembly.GetEntryAssembly()?.GetName().Version?.ToString() ??
            "Unknown (assembly version unavailable)";
        Assert.Contains(
            "assembly version=" + expected,
            ReadOnlyNativeAboutEvidence.Read(Catalog.LoadEmbedded())[0],
            StringComparison.Ordinal
        );
    }

    /// <summary>Process architecture comes from the actual running process.</summary>
    [Fact]
    public void NativeArchitectureIsObserved()
    {
        var report = ReadOnlyNativeAboutEvidence.Read(Catalog.LoadEmbedded());
        Assert.Contains(RuntimeInformation.ProcessArchitecture.ToString(), report[1], StringComparison.Ordinal);
        Assert.Contains("qualification: Unknown", report[1], StringComparison.Ordinal);
    }

    /// <summary>Actual runtime and original 342 controls are faithfully counted.</summary>
    [Fact]
    public void OriginalCatalogAndRuntimeAreReported()
    {
        var report = ReadOnlyNativeAboutEvidence.Read(Catalog.LoadEmbedded());
        Assert.Equal(6, report.Count);
        Assert.Contains(RuntimeInformation.FrameworkDescription, report[2], StringComparison.Ordinal);
        Assert.Contains("Original security controls=342", report[4], StringComparison.Ordinal);
        Assert.Contains("independently admitted=0", report[4], StringComparison.Ordinal);
        Assert.Contains("pending or prohibited=342", report[4], StringComparison.Ordinal);
    }

    /// <summary>No saved or active profile is invented by the About view.</summary>
    [Fact]
    public void UnknownProfileAndPrivilegedStatusRemainUnknown()
    {
        var report = ReadOnlyNativeAboutEvidence.Read(Catalog.LoadEmbedded());
        Assert.Contains("Unknown (unrecognized in-memory selection)", report[3], StringComparison.Ordinal);
        Assert.Contains("Apply, Reset, baseline imports", report[5], StringComparison.Ordinal);
        Assert.Contains("not a signed or qualified production installer", report[2], StringComparison.Ordinal);
    }

    /// <summary>Missing or forged original controls cannot be displayed as compliant.</summary>
    [Fact]
    public void InvalidOriginalCatalogFailsClosed()
    {
        var original = Catalog.LoadEmbedded();
        Assert.Throws<ArgumentNullException>(() => ReadOnlyNativeAboutEvidence.Read(null!));
        Assert.Throws<InvalidDataException>(() => ReadOnlyNativeAboutEvidence.Read(original.Take(3).ToArray()));
        Assert.Throws<InvalidDataException>(() => ReadOnlyNativeAboutEvidence.Read(original.Reverse().ToArray()));
    }
}
