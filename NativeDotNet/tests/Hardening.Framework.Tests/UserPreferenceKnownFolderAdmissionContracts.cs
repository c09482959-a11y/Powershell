// <copyright file="UserPreferenceKnownFolderAdmissionContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;

/// <summary>Pure lexical known-folder tests; never inspect or alter the current user's profile.</summary>
public sealed class UserPreferenceKnownFolderAdmissionContracts
{
    private const string Base = @"C:\Users\TestUser\AppData\Local";
    private const string Exact = Base + @"\WindowsSecurityHardening";

    /// <summary>Verifies exact known folder child is only lexically eligible.</summary>
    [Fact]
    public void ExactKnownFolderChildIsOnlyLexicallyEligible()
    {
        AclAssessment assessment = UserPreferenceKnownFolderAdmission.EvaluateCanonicalChild(Base, Exact);
        Assert.True(assessment.Accepted);
        Assert.Contains("no storage", assessment.Reason, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Verifies other destinations never become authorized.</summary>
    /// <param name="requested">Input used by this test contract.</param>
    [Theory]
    [InlineData(@"C:\Users\TestUser\AppData\Local\WindowsSecurityHardeningOther")]
    [InlineData(@"C:\Users\TestUser\AppData\Local\WindowsSecurityHardening\Nested")]
    [InlineData(@"C:\Users\TestUser\AppData\Local\Other")]
    [InlineData(@"C:\Users\Other\AppData\Local\WindowsSecurityHardening")]
    [InlineData(@"D:\Users\TestUser\AppData\Local\WindowsSecurityHardening")]
    [InlineData(@"C:\ProgramData\WindowsSecurityHardening")]
    public void OtherDestinationsNeverBecomeAuthorized(string requested)
    {
        Assert.False(UserPreferenceKnownFolderAdmission.EvaluateCanonicalChild(Base, requested).Accepted);
    }

    /// <summary>Verifies normalized and alternate stream paths fail closed.</summary>
    /// <param name="requested">Input used by this test contract.</param>
    [Theory]
    [InlineData(@"C:\Users\TestUser\AppData\Local\X\..\WindowsSecurityHardening")]
    [InlineData(@"C:\Users\TestUser\AppData\Local\.\WindowsSecurityHardening")]
    [InlineData(@"C:\Users\TestUser\AppData\Local\..\Local\WindowsSecurityHardening")]
    [InlineData(@"C:\Users\TestUser\AppData\Local\WindowsSecurityHardening.")]
    [InlineData(@"C:\Users\TestUser\AppData\Local\WindowsSecurityHardening::$DATA")]
    public void NormalizedAndAlternateStreamPathsFailClosed(string requested)
    {
        Assert.False(UserPreferenceKnownFolderAdmission.EvaluateCanonicalChild(Base, requested).Accepted);
    }

    /// <summary>Verifies network device and relative paths fail closed.</summary>
    /// <param name="requested">Input used by this test contract.</param>
    [Theory]
    [InlineData(@"\\server\share\WindowsSecurityHardening")]
    [InlineData(@"\\?\C:\Users\TestUser\AppData\Local\WindowsSecurityHardening")]
    [InlineData(@"\\.\C:\Users\TestUser\AppData\Local\WindowsSecurityHardening")]
    [InlineData("relative")]
    [InlineData("")]
    public void NetworkDeviceAndRelativePathsFailClosed(string requested)
    {
        Assert.False(UserPreferenceKnownFolderAdmission.EvaluateCanonicalChild(Base, requested).Accepted);
    }

    /// <summary>Verifies spoofed local app data bases fail closed.</summary>
    /// <param name="otherBase">Input used by this test contract.</param>
    [Theory]
    [InlineData(@"C:\Users\TestUser\AppData\LocalOther")]
    [InlineData(@"C:\Users\TestUser\AppData\Roaming")]
    [InlineData(@"C:\Windows\Temp")]
    [InlineData(@"C:\Users\TestUser\AppData\Local\Child")]
    [InlineData(@"C:\Users\TestUser\AppData\Local\..\Local")]
    public void SpoofedLocalAppDataBasesFailClosed(string otherBase)
    {
        Assert.False(UserPreferenceKnownFolderAdmission.EvaluateCanonicalChild(
            otherBase, Exact).Accepted);
    }

    /// <summary>Verifies case insensitivity matches windows path semantics.</summary>
    [Fact]
    public void CaseInsensitivityMatchesWindowsPathSemantics()
    {
        Assert.True(UserPreferenceKnownFolderAdmission.EvaluateCanonicalChild(
            Base.ToUpperInvariant(), Exact).Accepted);
    }

    /// <summary>Verifies missing base fails closed.</summary>
    [Fact]
    public void MissingBaseFailsClosed()
    {
        Assert.False(UserPreferenceKnownFolderAdmission.EvaluateCanonicalChild(null, Exact).Accepted);
    }

    /// <summary>Verifies missing destination fails closed.</summary>
    [Fact]
    public void MissingDestinationFailsClosed()
    {
        Assert.False(UserPreferenceKnownFolderAdmission.EvaluateCanonicalChild(Base, null).Accepted);
    }
}
