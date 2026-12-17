// <copyright file="AclInspectionChecks.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows.Checks;

using System.Security.AccessControl;
using Hardening.Windows;

/// <summary>Contains checks for protected descriptor acceptance and rejection fixtures.</summary>
internal static class AclInspectionChecks
{
    /// <summary>Executes the checks for protected descriptor acceptance and rejection fixtures.</summary>
    /// <returns>The number of completed checks.</returns>
    public static int Run()
    {
        int count = 0;
        void Check(bool ok, string label)
        {
            if (!ok)
            {
                throw new InvalidOperationException(label);
            }

            count++;
            Console.WriteLine("PASS " + label);
        }

        bool Accept(string s) => ProtectedAclInspection.Evaluate(new RawSecurityDescriptor(s)).Accepted;
        Check(Accept("O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)"), "strict protected descriptor");
        Check(!Accept("O:BUG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)"), "untrusted owner rejected");
        Check(!Accept("O:BAG:BAD:(A;;FA;;;SY)(A;;FA;;;BA)"), "unprotected DACL rejected");
        Check(!Accept("O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)"), "untrusted principal rejected");
        Check(!Accept("O:BAG:BAD:P(A;;FA;;;SY)"), "missing administrators rejected");
        Check(!Accept("O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(D;;FW;;;BU)"), "unqualified deny ACE rejected");
        Check(!Accept("O:BAG:BAD:P(A;ID;FA;;;SY)(A;;FA;;;BA)"), "inherited ACE rejected");
        Check(!Accept("O:BAG:BAD:P(A;IO;FA;;;SY)(A;;FA;;;BA)"), "inherit-only ACE rejected");
        Check(!ProtectedAclInspection.InspectExisting(Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N")), directory: true).Accepted, "missing directory rejected");
        Check(ReadinessReport.Build().Any(s => string.Equals(s, "Native Apply Hardening and Reset to Windows Defaults: BLOCKED.", StringComparison.Ordinal)), "readiness never grants authority");
        return count;
    }
}