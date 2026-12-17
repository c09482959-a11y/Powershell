// <copyright file="ScalarPriorChecks.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Persistence.Checks;

using System.Text;
using Hardening.Domain;
using Hardening.Persistence;

/// <summary>Contains checks for scalar prior decoding and empty or absent ambiguity.</summary>
internal static class ScalarPriorChecks
{
    /// <summary>Executes the checks for scalar prior decoding and empty or absent ambiguity.</summary>
    /// <returns>The number of completed checks.</returns>
    public static int Run()
    {
        var catalog = Catalog.LoadEmbedded();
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

        string Fixture(string id, string kind, string value) => $"""
<Objs xmlns="http://schemas.microsoft.com/powershell/2004/04"><Obj><MS>
<I32 N="Schema">1</I32><S N="CatalogHash">{Catalog.ExpectedHash}</S><B N="Pending">true</B>
<S N="Preset">Minimum</S><S N="Mode">Custom</S><S N="RunDir">fixture</S><Obj N="Desired"><LST><S>{id}</S></LST></Obj>
<Obj N="Managed"><DCT><En><S N="Key">{id}</S><Obj N="Value"><DCT>
<En><S N="Key">Kind</S><S N="Value">{kind}</S></En><En><S N="Key">Prior</S><S N="Value">{value}</S></En>
</DCT></Obj></En></DCT></Obj></MS></Obj></Objs>
""";
        ScalarPrior Read(string xml)
        {
            using var stream = new MemoryStream(Encoding.UTF8.GetBytes(xml));
            return LegacyScalarPrior.Inspect(stream, catalog).Single();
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

        Check(string.Equals(Read(Fixture("S001", "Security", "-1")).Value, "-1", StringComparison.Ordinal), "security prior sentinel preserved");
        Check(Read(Fixture("S014", "Security", string.Empty)).Status == PriorStatus.EmptyOrAbsent, "legacy empty/absent ambiguity retained");
        Check(string.Equals(Read(Fixture("L001", "Local", "Disabled")).Value, "Disabled", StringComparison.Ordinal), "SMB prior preserved");
        Check(Read(Fixture("R001", "Registry", "CLEAR")).Status == PriorStatus.Deferred, "registry nested snapshot deferred");
        Reject(Fixture("S001", "Security", "invalid"), "invalid scalar prior");
        Reject(Fixture("L001", "Local", "EnablePending"), "pending SMB prior rejected");
        Reject(Fixture("S001", "Registry", "1"), "mismatched prior kind");
        return count;
    }
}