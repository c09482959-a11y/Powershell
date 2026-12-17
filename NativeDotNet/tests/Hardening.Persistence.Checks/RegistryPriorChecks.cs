// <copyright file="RegistryPriorChecks.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Persistence.Checks;

using System.Text;
using Hardening.Domain;
using Hardening.Persistence;

/// <summary>Contains checks for typed registry prior fixtures and absent, zero and deletion distinctions.</summary>
internal static class RegistryPriorChecks
{
    /// <summary>Executes the checks for typed registry prior fixtures and absent, zero and deletion distinctions.</summary>
    /// <returns>The number of completed checks.</returns>
    public static int Run()
    {
        var catalog = Catalog.LoadEmbedded(); int count = 0;
        void Check(bool ok, string label)
        {
            if (!ok)
            {
                throw new InvalidOperationException(label);
            }
            count++;
            Console.WriteLine("PASS " + label);
        }
        var user = catalog.First(r => string.Equals(r.Kind, "Registry", StringComparison.Ordinal) && string.Equals(r.Scope, "User", StringComparison.Ordinal)).Id;
        string Fixture(string id, string prior, string had, string live) => $"""
<Objs xmlns="http://schemas.microsoft.com/powershell/2004/04"><Obj><MS>
<I32 N="Schema">1</I32><S N="CatalogHash">{Catalog.ExpectedHash}</S><B N="Pending">true</B>
<S N="Preset">Minimum</S><S N="Mode">Custom</S><S N="RunDir">fixture</S><Obj N="Desired"><LST><S>{id}</S></LST></Obj>
<Obj N="Managed"><DCT><En><S N="Key">{id}</S><Obj N="Value"><DCT>
<En><S N="Key">Kind</S><S N="Value">Registry</S></En>
<En><S N="Key">Prior</S><S N="Value">{prior}</S></En>
<En><S N="Key">HadPolicy</S><B N="Value">{had}</B></En>
<En><S N="Key">Live</S>{live}</En>
</DCT></Obj></En></DCT></Obj></MS></Obj></Objs>
""";
        RegistryPrior Read(string xml)
        {
            using var stream = new MemoryStream(Encoding.UTF8.GetBytes(xml));
            return LegacyRegistryPrior.Inspect(stream, catalog).Single();
        }
        void Reject(string xml, string label)
        {
            try
            {
                Read(xml);
            }
            catch (InvalidDataException)
            {
                Check(ok: true, label);
                return;
            }
            throw new InvalidOperationException("Accepted " + label);
        }
        const string machine = "<Obj N=\"Value\"><DCT /></Obj>";
        const string nil = "<Nil N=\"Value\" />";
        Check(Read(Fixture("R001", "CLEAR", "false", machine)) is { HadPolicy: false, HasLiveSnapshot: true }, "absent machine policy preserved");
        Check(string.Equals(Read(Fixture("R001", "DWORD:0", "true", machine)).PolicyValue, "DWORD:0", StringComparison.Ordinal), "zero prior preserved");
        Check(Read(Fixture(user, "DELETE", "true", nil)) is { HadPolicy: true, HasLiveSnapshot: false }, "user deletion prior preserved");
        Reject(Fixture("R001", "DWORD:1", "false", machine), "absent prior inconsistent");
        Reject(Fixture("R001", "CLEAR", "false", nil), "machine snapshot missing");
        Reject(Fixture(user, "CLEAR", "false", machine), "user snapshot unexpected");
        Reject(Fixture("R001", "unexpected", "true", machine), "unsupported policy prior");
        RegistryPrior Typed(string prior, string had)
        {
            using var stream = new MemoryStream(Encoding.UTF8.GetBytes(Fixture(user, prior, had, nil)));
            return LegacyRegistryPrior.InspectTyped(stream, catalog).Single();
        }
        CheckTypedPriors(Typed, Check);
        return count;
    }

    private static void CheckTypedPriors(Func<string, string, RegistryPrior> typed, Action<bool, string> check)
    {
        check(typed("DWORD:0xFFFFFFFF", "true").PolicyEncodingInspected, "typed hexadecimal prior");
        check(typed("QWORD:18446744073709551615", "true").PolicyEncodingInspected, "typed QWORD prior");
        check(typed("SZ:", "true").PolicyEncodingInspected, "typed empty policy string");
        check(typed("CLEAR", "false").PolicyEncodingInspected, "typed absent policy");
        check(!typed("CLEAR", "true").PolicyEncodingInspected, "present CLEAR remains unresolved");
        check(!typed("MULTISZ:raw", "true").PolicyEncodingInspected, "unqualified multi-string remains unresolved");
        check(!typed("BINARY:raw", "true").PolicyEncodingInspected, "unqualified binary remains unresolved");
        try
        {
            typed("DWORD:4294967296", "true");
            throw new NotSupportedException("Overflow accepted");
        }
        catch (InvalidDataException)
        {
            check(true, "typed numeric overflow rejected");
        }
    }
}
