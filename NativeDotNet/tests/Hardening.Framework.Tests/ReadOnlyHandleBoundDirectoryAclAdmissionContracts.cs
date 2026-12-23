// <copyright file="ReadOnlyHandleBoundDirectoryAclAdmissionContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Security.AccessControl;
using System.Security.Principal;
using Xunit;

/// <summary>Native one-handle directory identity/ACL tests: disposable synthetic directory only.</summary>
public sealed class ReadOnlyHandleBoundDirectoryAclAdmissionContracts
{
    /// <summary>Verifies reparse or nondirectory metadata is rejected.</summary>
    /// <param name="attributes">Input used by this test contract.</param>
    [Theory]
    [InlineData(0u)]
    [InlineData(0x00000410u)]
    [InlineData(0x00000400u)]
    public void ReparseOrNondirectoryMetadataIsRejected(uint attributes)
    {
        Assert.False(ReadOnlyHandleBoundDirectoryAclAdmission.EvaluateMetadata(attributes).Accepted);
    }

    /// <summary>Verifies regular directory metadata is eligible but not write authority.</summary>
    [Fact]
    public void RegularDirectoryMetadataIsEligibleButNotWriteAuthority()
    {
        var status = ReadOnlyHandleBoundDirectoryAclAdmission.EvaluateMetadata(0x00000010u);
        Assert.True(status.Accepted);
        Assert.Contains("read-only", status.Reason, StringComparison.Ordinal);
    }

    /// <summary>Verifies ineligible paths cannot open or create directories.</summary>
    /// <param name="candidate">Input used by this test contract.</param>
    [Theory]
    [InlineData("")]
    [InlineData("relative")]
    [InlineData(@"\\server\share\WindowsSecurityHardening")]
    [InlineData(@"\\?\C:\Users\TestUser\AppData\Local\WindowsSecurityHardening")]
    [InlineData(@"C:\Test\WindowsSecurityHardening:stream")]
    [InlineData(@"C:\")]
    public void IneligiblePathsCannotOpenOrCreateDirectories(string candidate)
    {
        using WindowsIdentity identity = WindowsIdentity.GetCurrent();
        Assert.NotNull(identity.User);
        Assert.False(ReadOnlyHandleBoundDirectoryAclAdmission.InspectExistingDirectory(
            candidate, identity.User).Accepted);
    }

    /// <summary>Verifies missing directory is not created.</summary>
    [Fact]
    public void MissingDirectoryIsNotCreated()
    {
        using WindowsIdentity identity = WindowsIdentity.GetCurrent();
        Assert.NotNull(identity.User);
        string absent = Path.Combine(
            AppContext.BaseDirectory, "missing-held-directory-" + Guid.NewGuid().ToString("N"));
        Assert.False(ReadOnlyHandleBoundDirectoryAclAdmission.InspectExistingDirectory(
            absent, identity.User).Accepted);
        Assert.False(Directory.Exists(absent));
    }

    /// <summary>Verifies existing private directory acl uses one opened handle without writers.</summary>
    [Fact]
    public void ExistingPrivateDirectoryAclUsesOneOpenedHandleWithoutWriters()
    {
        using WindowsIdentity current = WindowsIdentity.GetCurrent();
        SecurityIdentifier? sid = current.User;
        Assert.NotNull(sid);
        string path = Path.Combine(
            AppContext.BaseDirectory, "held-directory-acl-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(path);
        try
        {
            DirectorySecurity acl = new();
            acl.SetOwner(sid);
            acl.SetAccessRuleProtection(true, false);
            foreach (SecurityIdentifier trusted in new[]
            {
                sid,
                new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
            })
            {
                acl.AddAccessRule(new FileSystemAccessRule(
                    trusted,
                    FileSystemRights.FullControl,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                    PropagationFlags.None,
                    AccessControlType.Allow));
            }

            new DirectoryInfo(path).SetAccessControl(acl);
            AclAssessment inspection = ReadOnlyHandleBoundDirectoryAclAdmission.InspectExistingDirectory(
                path, sid);
            if (current.IsAuthenticated && sid.IsAccountSid())
            {
                Assert.True(inspection.Accepted, inspection.Reason);
                Assert.Contains(
                    "ancestor and future writer custody remain unqualified",
                    inspection.Reason,
                    StringComparison.Ordinal);
            }
            else
            {
                Assert.False(inspection.Accepted);
            }

            Assert.True(Directory.Exists(path));
            Assert.Empty(Directory.EnumerateFileSystemEntries(path));
        }
        finally
        {
            Directory.Delete(path);
        }
    }

    /// <summary>Verifies inherited untrusted directory acl must fail even if the directory exists.</summary>
    [Fact]
    public void InheritedUntrustedDirectoryAclMustFailEvenIfTheDirectoryExists()
    {
        using WindowsIdentity current = WindowsIdentity.GetCurrent();
        Assert.NotNull(current.User);
        string path = Path.Combine(
            AppContext.BaseDirectory, "unqualified-directory-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(path);
        try
        {
            DirectorySecurity acl = new();
            acl.SetOwner(current.User);
            acl.SetAccessRuleProtection(true, false);
            acl.AddAccessRule(new FileSystemAccessRule(
                current.User,
                FileSystemRights.FullControl,
                AccessControlType.Allow));
            new DirectoryInfo(path).SetAccessControl(acl);

            AclAssessment status = ReadOnlyHandleBoundDirectoryAclAdmission.InspectExistingDirectory(
                path, current.User);
            Assert.False(status.Accepted);
            Assert.True(Directory.Exists(path));
        }
        finally
        {
            Directory.Delete(path);
        }
    }

    /// <summary>Verifies machine system identity cannot be a profile storage user.</summary>
    [Fact]
    public void MachineSystemIdentityCannotBeAProfileStorageUser()
    {
        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        Assert.False(ReadOnlyHandleBoundDirectoryAclAdmission.InspectExistingDirectory(
            @"C:\Missing\WindowsSecurityHardening", system).Accepted);
    }

    /// <summary>Verifies read only current user known folder preflight does not create application folder.</summary>
    [Fact]
    public void ReadOnlyCurrentUserKnownFolderPreflightDoesNotCreateApplicationFolder()
    {
        string missing = Path.Combine(
            Environment.GetFolderPath(
                Environment.SpecialFolder.LocalApplicationData,
                Environment.SpecialFolderOption.DoNotVerify),
            "WindowsSecurityHardening");
        bool existed = Directory.Exists(missing);
        var report = UserPreferenceKnownFolderAdmission.InspectCurrentUser(missing);
        Assert.False(report.Accepted);
        Assert.Equal(existed, Directory.Exists(missing));
    }
}
