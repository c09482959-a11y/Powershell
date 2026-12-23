// <copyright file="UserPreferenceDirectoryAclAdmissionContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Security.AccessControl;
using System.Security.Principal;
using Xunit;

/// <summary>All ACL admission tests use synthetic SDDL; real machine permissions are never changed.</summary>
public sealed class UserPreferenceDirectoryAclAdmissionContracts
{
    private const string GoodAcl =
        "D:P(A;OICI;FA;;;S-1-5-21-111111111-222222222-333333333-1001)" +
        "(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

    private static readonly SecurityIdentifier User =
        new("S-1-5-21-111111111-222222222-333333333-1001");

    /// <summary>Verifies private user admin system descriptor is only preflight not path authority.</summary>
    [Fact]
    public void PrivateUserAdminSystemDescriptorIsOnlyPreflightNotPathAuthority()
    {
        AclAssessment a = UserPreferenceDirectoryAclAdmission.Evaluate(
            Descriptor(User.Value, GoodAcl), User);
        Assert.True(a.Accepted);
        Assert.Contains("not proved", a.Reason, StringComparison.Ordinal);
    }

    /// <summary>Verifies owner mismatch cannot pass.</summary>
    [Fact]
    public void OwnerMismatchCannotPass()
    {
        Assert.False(UserPreferenceDirectoryAclAdmission.Evaluate(
            Descriptor("SY", GoodAcl), User).Accepted);
    }

    /// <summary>Verifies untrusted or incomplete dacl is rejected.</summary>
    /// <param name="sddl">Input used by this test contract.</param>
    [Theory]
    [InlineData("D:(A;OICI;FA;;;S-1-5-21-111111111-222222222-333333333-1001)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")]
    [InlineData("D:P(A;OICI;FA;;;S-1-5-21-111111111-222222222-333333333-1001)(A;OICI;FA;;;SY)")]
    [InlineData("D:P(A;OICI;FA;;;S-1-5-21-111111111-222222222-333333333-1001)(A;OICI;FA;;;SY)(A;OICI;FR;;;BA)")]
    [InlineData("D:P(A;OICI;FA;;;S-1-5-21-111111111-222222222-333333333-1001)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FR;;;WD)")]
    [InlineData("D:P(A;OICI;FA;;;S-1-5-21-111111111-222222222-333333333-1001)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FR;;;BU)")]
    [InlineData("D:P(A;OICI;FA;;;S-1-5-21-111111111-222222222-333333333-1001)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FR;;;AU)")]
    [InlineData("D:P(A;OICI;FA;;;S-1-5-21-111111111-222222222-333333333-1001)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(D;;FR;;;WD)")]
    public void UntrustedOrIncompleteDaclIsRejected(string sddl)
    {
        Assert.False(UserPreferenceDirectoryAclAdmission.Evaluate(
            Descriptor(User.Value, sddl), User).Accepted);
    }

    /// <summary>Verifies builtin machine principal cannot be expected private user.</summary>
    [Fact]
    public void BuiltinMachinePrincipalCannotBeExpectedPrivateUser()
    {
        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        Assert.False(UserPreferenceDirectoryAclAdmission.Evaluate(
            Descriptor("SY", "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"), system).Accepted);
    }

    /// <summary>Verifies well known groups cannot be admitted as expected user.</summary>
    /// <param name="broadSid">Input used by this test contract.</param>
    [Theory]
    [InlineData("S-1-5-32-545")]
    [InlineData("S-1-5-11")]
    [InlineData("S-1-1-0")]
    public void WellKnownGroupsCannotBeAdmittedAsExpectedUser(string broadSid)
    {
        var group = new SecurityIdentifier(broadSid);
        string descriptor = "O:" + broadSid + "G:" + broadSid +
            "D:P(A;OICI;FA;;;" + broadSid + ")(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
        Assert.False(UserPreferenceDirectoryAclAdmission.Evaluate(
            new RawSecurityDescriptor(descriptor), group).Accepted);
    }

    /// <summary>Verifies unqualified paths fail without creation.</summary>
    /// <param name="path">Input used by this test contract.</param>
    [Theory]
    [InlineData("relative")]
    [InlineData("")]
    public void UnqualifiedPathsFailWithoutCreation(string path)
    {
        Assert.False(UserPreferenceDirectoryAclAdmission.InspectExistingDirectory(path, User).Accepted);
    }

    /// <summary>Verifies missing full path is rejected without creation.</summary>
    [Fact]
    public void MissingFullPathIsRejectedWithoutCreation()
    {
        string missing = Path.Combine(AppContext.BaseDirectory, "never-create-" + Guid.NewGuid().ToString("N"));
        Assert.False(UserPreferenceDirectoryAclAdmission.InspectExistingDirectory(missing, User).Accepted);
        Assert.False(Directory.Exists(missing));
    }

    private static RawSecurityDescriptor Descriptor(string owner, string dacl) =>
        new("O:" + owner + "G:" + owner + dacl);
}
