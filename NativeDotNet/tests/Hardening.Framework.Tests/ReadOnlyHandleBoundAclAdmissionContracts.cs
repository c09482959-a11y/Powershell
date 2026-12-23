// <copyright file="ReadOnlyHandleBoundAclAdmissionContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Security.AccessControl;
using System.Security.Principal;
using Xunit;

/// <summary>Tests one held Win32 file-handle ACL reader using disposable scratch files only.</summary>
public sealed class ReadOnlyHandleBoundAclAdmissionContracts
{
    /// <summary>Verifies unsafe paths reject without creating any preference file.</summary>
    /// <param name="path">Input used by this test contract.</param>
    [Theory]
    [InlineData("")]
    [InlineData("relative")]
    [InlineData(@"\\server\share\application-preferences.json")]
    [InlineData(@"\\?\C:\Windows\application-preferences.json")]
    [InlineData(@"C:\Test\application-preferences.json:stream")]
    public void UnsafePathsRejectWithoutCreatingAnyPreferenceFile(string path)
    {
        using WindowsIdentity user = WindowsIdentity.GetCurrent();
        Assert.NotNull(user.User);
        Assert.False(ReadOnlyHandleBoundAclAdmission.InspectExistingFile(
            path, user.User, "application-preferences.json").Accepted);
    }

    /// <summary>Verifies unrecognized artifacts reject immediately.</summary>
    /// <param name="name">Input used by this test contract.</param>
    [Theory]
    [InlineData("application-preferences.json.bak")]
    [InlineData(".application-preferences.lock ")]
    [InlineData(".unexpected")]
    public void UnrecognizedArtifactsRejectImmediately(string name)
    {
        using WindowsIdentity user = WindowsIdentity.GetCurrent();
        Assert.NotNull(user.User);
        Assert.False(ReadOnlyHandleBoundAclAdmission.InspectExistingFile(
            @"C:\Nonexistent\user-storage-test-only.bin", user.User, name).Accepted);
    }

    /// <summary>Verifies missing valid file is never created.</summary>
    [Fact]
    public void MissingValidFileIsNeverCreated()
    {
        using WindowsIdentity user = WindowsIdentity.GetCurrent();
        Assert.NotNull(user.User);
        string root = Path.Combine(AppContext.BaseDirectory, "missing-handle-acl-" + Guid.NewGuid().ToString("N"));
        string file = Path.Combine(root, "application-preferences.json");
        Assert.False(ReadOnlyHandleBoundAclAdmission.InspectExistingFile(
            file, user.User, "application-preferences.json").Accepted);
        Assert.False(File.Exists(file));
        Assert.False(Directory.Exists(root));
    }

    /// <summary>Verifies actual private synthetic file acl can be read through one held handle.</summary>
    /// <param name="name">Input used by this test contract.</param>
    [Theory]
    [InlineData("application-preferences.json")]
    [InlineData(".application-preferences.lock")]
    public void ActualPrivateSyntheticFileAclCanBeReadThroughOneHeldHandle(string name)
    {
        using WindowsIdentity current = WindowsIdentity.GetCurrent();
        SecurityIdentifier? sid = current.User;
        Assert.True(current.IsAuthenticated);
        Assert.NotNull(sid);

        // This test must run under LocalSystem as a strict negative fixture as well.
        // Only a real account token may qualify its positive filesystem branch.
        string root = Path.Combine(AppContext.BaseDirectory, "held-file-acl-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        try
        {
            string file = Path.Combine(root, name);
            File.WriteAllText(file, "Synthetic file; never production settings.");
            FileSecurity security = new();
            security.SetOwner(sid);
            security.SetAccessRuleProtection(true, false);
            security.AddAccessRule(new FileSystemAccessRule(
                sid,
                FileSystemRights.FullControl,
                AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                FileSystemRights.FullControl,
                AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                FileSystemRights.FullControl,
                AccessControlType.Allow));
            new FileInfo(file).SetAccessControl(security);

            AclAssessment result = ReadOnlyHandleBoundAclAdmission.InspectExistingFile(file, sid, name);
            if (sid.IsAccountSid())
            {
                // Positive native acceptance requires a real interactive-user-shaped token.
                Assert.True(result.Accepted, result.Reason);
                Assert.Contains("storage authorization remains disabled", result.Reason, StringComparison.Ordinal);
            }
            else
            {
                // Windows LocalSystem is NOT a user-profile owner and must never pass.
                Assert.False(result.Accepted);
                Assert.Contains("not an account-shaped identity", result.Reason, StringComparison.Ordinal);
            }

            Assert.Equal("Synthetic file; never production settings.", File.ReadAllText(file));

            AclAssessment wrongLeaf = ReadOnlyHandleBoundAclAdmission.InspectExistingFile(
                file, sid, string.Equals(name, ".application-preferences.lock", StringComparison.Ordinal) ? "application-preferences.json" : ".application-preferences.lock");
            Assert.False(wrongLeaf.Accepted);
        }
        finally
        {
            Directory.Delete(root, true);
        }
    }

    /// <summary>Verifies local system cannot open private user preferences even when file is missing.</summary>
    [Fact]
    public void LocalSystemCannotOpenPrivateUserPreferencesEvenWhenFileIsMissing()
    {
        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        AclAssessment result = ReadOnlyHandleBoundAclAdmission.InspectExistingFile(
            @"C:\Missing\application-preferences.json", system, "application-preferences.json");
        Assert.False(result.Accepted);
        Assert.Contains("not an account-shaped identity", result.Reason, StringComparison.Ordinal);
    }

    /// <summary>Verifies directory cannot be accepted as a file.</summary>
    [Fact]
    public void DirectoryCannotBeAcceptedAsAFile()
    {
        using WindowsIdentity current = WindowsIdentity.GetCurrent();
        Assert.NotNull(current.User);
        string directory = Path.Combine(AppContext.BaseDirectory, "held-file-acl-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        try
        {
            Assert.False(ReadOnlyHandleBoundAclAdmission.InspectExistingFile(
                directory, current.User, "application-preferences.json").Accepted);
        }
        finally
        {
            Directory.Delete(directory);
        }
    }
}
