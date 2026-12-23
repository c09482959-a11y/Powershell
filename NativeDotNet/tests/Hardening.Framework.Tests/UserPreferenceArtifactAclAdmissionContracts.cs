// <copyright file="UserPreferenceArtifactAclAdmissionContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Security.AccessControl;
using System.Security.Principal;
using Xunit;

/// <summary>Synthetic artifact ACL contracts. No real user files, profiles or security policies touched.</summary>
public sealed class UserPreferenceArtifactAclAdmissionContracts
{
    private const string UserSid = "S-1-5-21-111111111-222222222-333333333-1001";
    private const string FullDacl = "D:P(A;;FA;;;" + UserSid +
        ")(A;;FA;;;SY)(A;;FA;;;BA)";

    private static readonly SecurityIdentifier User = new(UserSid);

    /// <summary>Verifies both exact file types permit only synthetic descriptor preflight.</summary>
    /// <param name="name">Input used by this test contract.</param>
    [Theory]
    [InlineData("application-preferences.json")]
    [InlineData(".application-preferences.lock")]
    public void BothExactFileTypesPermitOnlySyntheticDescriptorPreflight(string name)
    {
        AclAssessment result = UserPreferenceArtifactAclAdmission.Evaluate(
            Descriptor(UserSid, FullDacl), User, name);
        Assert.True(result.Accepted);
        Assert.Contains("unproven", result.Reason, StringComparison.Ordinal);
    }

    /// <summary>Verifies unexpected artifact names reject even trusted dacl.</summary>
    /// <param name="name">Input used by this test contract.</param>
    [Theory]
    [InlineData("")]
    [InlineData("application-preferences.json.bak")]
    [InlineData(".application-preferences.lock.bak")]
    [InlineData("application-preferences.json::$DATA")]
    [InlineData(@"..\application-preferences.json")]
    [InlineData(@"C:\Users\TestUser\AppData\Local\application-preferences.json")]
    [InlineData(@"\\server\share\application-preferences.json")]
    [InlineData(".pending")]
    [InlineData("application-preferences.json.")]
    [InlineData(".application-preferences.lock ")]
    public void UnexpectedArtifactNamesRejectEvenTrustedDacl(string name)
    {
        Assert.False(UserPreferenceArtifactAclAdmission.Evaluate(
            Descriptor(UserSid, FullDacl), User, name).Accepted);
    }

    /// <summary>Verifies null artifact name fails closed.</summary>
    [Fact]
    public void NullArtifactNameFailsClosed()
    {
        Assert.False(UserPreferenceArtifactAclAdmission.Evaluate(
            Descriptor(UserSid, FullDacl), User, null).Accepted);
    }

    /// <summary>Verifies inherited untrusted or reduced rights fail closed.</summary>
    /// <param name="dacl">Input used by this test contract.</param>
    [Theory]
    [InlineData("D:(A;;FA;;;" + UserSid + ")(A;;FA;;;SY)(A;;FA;;;BA)")]
    [InlineData("D:P(A;OICI;FA;;;" + UserSid + ")(A;;FA;;;SY)(A;;FA;;;BA)")]
    [InlineData("D:P(A;;FA;;;" + UserSid + ")(A;OI;FA;;;SY)(A;;FA;;;BA)")]
    [InlineData("D:P(A;;FA;;;" + UserSid + ")(A;CI;FA;;;SY)(A;;FA;;;BA)")]
    [InlineData("D:P(A;;FA;;;" + UserSid + ")(A;;FA;;;SY)(A;;FR;;;BA)")]
    [InlineData("D:P(A;;FA;;;" + UserSid + ")(A;;FA;;;SY)")]
    [InlineData("D:P(A;;FA;;;" + UserSid + ")(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;WD)")]
    [InlineData("D:P(A;;FA;;;" + UserSid + ")(A;;FA;;;SY)(A;;FA;;;BA)(D;;FR;;;WD)")]
    public void InheritedUntrustedOrReducedRightsFailClosed(string dacl)
    {
        Assert.False(UserPreferenceArtifactAclAdmission.Evaluate(
            Descriptor(UserSid, dacl), User, "application-preferences.json").Accepted);
    }

    /// <summary>Verifies owner mismatches cannot pass.</summary>
    [Fact]
    public void OwnerMismatchesCannotPass()
    {
        Assert.False(UserPreferenceArtifactAclAdmission.Evaluate(
            Descriptor("SY", FullDacl), User, ".application-preferences.lock").Accepted);
    }

    /// <summary>Verifies broad principal cannot masquerade as user.</summary>
    [Fact]
    public void BroadPrincipalCannotMasqueradeAsUser()
    {
        var group = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
        Assert.False(UserPreferenceArtifactAclAdmission.Evaluate(
            Descriptor(group.Value, "D:P(A;;FA;;;BU)(A;;FA;;;SY)(A;;FA;;;BA)"),
            group,
            "application-preferences.json").Accepted);
    }

    /// <summary>Verifies null descriptors and identity fail immediately.</summary>
    [Fact]
    public void NullDescriptorsAndIdentityFailImmediately()
    {
        Assert.Throws<ArgumentNullException>(() =>
            UserPreferenceArtifactAclAdmission.Evaluate(null!, User, "application-preferences.json"));
        Assert.Throws<ArgumentNullException>(() =>
            UserPreferenceArtifactAclAdmission.Evaluate(
                Descriptor(UserSid, FullDacl), null!, "application-preferences.json"));
    }

    /// <summary>Verifies read only current user inspection never creates a storage directory.</summary>
    /// <param name="artifact">Input used by this test contract.</param>
    [Theory]
    [InlineData("application-preferences.json")]
    [InlineData(".application-preferences.lock")]
    public void ReadOnlyCurrentUserInspectionNeverCreatesAStorageDirectory(string artifact)
    {
        string candidate = Path.Combine(
            AppContext.BaseDirectory,
            "not-current-user-LocalAppData-" + Guid.NewGuid().ToString("N"));
        AclAssessment result = UserPreferenceArtifactAclAdmission.InspectExistingCurrentUserFile(
            candidate, artifact);
        Assert.False(result.Accepted);
        Assert.False(Directory.Exists(candidate));
        Assert.False(File.Exists(Path.Combine(candidate, artifact)));
    }

    /// <summary>Verifies simple case variants follow windows file name semantics.</summary>
    [Fact]
    public void SimpleCaseVariantsFollowWindowsFileNameSemantics()
    {
        Assert.True(UserPreferenceArtifactAclAdmission.IsExpectedArtifactName(
            "APPLICATION-PREFERENCES.JSON"));
        Assert.True(UserPreferenceArtifactAclAdmission.IsExpectedArtifactName(
            ".APPLICATION-PREFERENCES.LOCK"));
    }

    private static RawSecurityDescriptor Descriptor(string owner, string dacl) =>
        new("O:" + owner + "G:" + owner + dacl);
}
