// <copyright file="PolicyComparison.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Domain;

/// <summary>Compares observed policy values against catalog targets without asserting actual enforcement.</summary>
public static class PolicyComparison
{
    /// <summary>Compares typed registry numbers, local observation labels, or ordered rights assignments as appropriate.</summary>
    /// <param name="entry">The catalog control supplying the comparison context.</param>
    /// <param name="actual">The observed value.</param>
    /// <param name="desired">The comparison target.</param>
    /// <returns>Whether the values match under the applicable comparison rule.</returns>
    public static bool Equal(CatalogEntry entry, string actual, string desired)
    {
        ArgumentNullException.ThrowIfNull(entry);
        ArgumentNullException.ThrowIfNull(actual);
        ArgumentNullException.ThrowIfNull(desired);
        if (string.Equals(entry.Kind, "Registry", StringComparison.Ordinal))
        {
            if (actual.StartsWith("DWORD:", StringComparison.Ordinal) || desired.StartsWith("DWORD:", StringComparison.Ordinal))
            {
                return actual.StartsWith("DWORD:", StringComparison.Ordinal) && desired.StartsWith("DWORD:", StringComparison.Ordinal) &&
                    RegistryPolicyScalar.TryUnsigned(actual[6..], 32, out var a) && RegistryPolicyScalar.TryUnsigned(desired[6..], 32, out var d) && a == d;
            }

            if (actual.StartsWith("QWORD:", StringComparison.Ordinal) || desired.StartsWith("QWORD:", StringComparison.Ordinal))
            {
                return actual.StartsWith("QWORD:", StringComparison.Ordinal) && desired.StartsWith("QWORD:", StringComparison.Ordinal) &&
                    RegistryPolicyScalar.TryUnsigned(actual[6..], 64, out var a) && RegistryPolicyScalar.TryUnsigned(desired[6..], 64, out var d) && a == d;
            }
        }

        if (string.Equals(entry.Id, "L001", StringComparison.Ordinal) && string.Equals(desired, "Disabled", StringComparison.Ordinal))
        {
            return actual is "Disabled" or "DisabledWithPayloadRemoved" or "Absent";
        }

        if (string.Equals(entry.Id, "L002", StringComparison.Ordinal) && string.Equals(desired, "Disabled on adapters", StringComparison.Ordinal))
        {
            return actual.Length > 20 && actual.StartsWith("Disabled (", StringComparison.Ordinal) && actual.EndsWith(" adapters)", StringComparison.Ordinal)
                && int.TryParse(actual.AsSpan(10, actual.Length - 20), System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out int count) && count > 0;
        }

        if (string.Equals(entry.Kind, "Security", StringComparison.Ordinal) && string.Equals(entry.Key, "Privilege Rights", StringComparison.Ordinal))
        {
            return TrySidSet(actual, out var observedSids) &&
                TrySidSet(desired, out var expectedSids) && observedSids.SetEquals(expectedSids);
        }

        return actual.Equals(desired, StringComparison.Ordinal);
    }

    /// <summary>Classifies a selected control using applicability, known policy, and live observations.</summary>
    /// <param name="entry">The catalog control.</param>
    /// <param name="applicable">Whether the recorded build threshold is satisfied.</param>
    /// <param name="selected">Whether the control is targeted.</param>
    /// <param name="policyKnown">Whether the current policy was readable.</param>
    /// <param name="policy">The current policy representation.</param>
    /// <param name="liveKnown">Whether the live value was readable.</param>
    /// <param name="live">The live value representation.</param>
    /// <returns>A display status that does not certify the effective security outcome.</returns>
    public static string Status(CatalogEntry entry, bool applicable, bool selected, bool policyKnown, string policy, bool liveKnown, string live)
    {
        ArgumentNullException.ThrowIfNull(entry);
        if (!applicable)
        {
            return "Unsupported build";
        }

        if (!selected)
        {
            return "Not targeted";
        }

        if (!policyKnown)
        {
            return "Unknown / unreadable";
        }

        if (!Equal(entry, policy, entry.EffectiveDesired))
        {
            return "Change needed";
        }

        if (string.Equals(entry.Kind, "Registry", StringComparison.Ordinal))
        {
            if (string.Equals(entry.Scope, "User", StringComparison.Ordinal))
            {
                return "Policy matches; user logon check";
            }

            if (!liveKnown)
            {
                return "Policy matches; live unknown";
            }

            if (!Equal(entry, live, entry.EffectiveDesired))
            {
                return "Policy matches; live differs";
            }
        }

        return "Configuration matches; effect not verified";
    }

    /// <summary>Accepts only bounded, unique, canonical SID assignments, including the empty rights set.</summary>
    private static bool TrySidSet(string input, out HashSet<string> identities)
    {
        identities = new(StringComparer.Ordinal);
        if (input.Length > 65_536)
        {
            return false;
        }

        if (input.Length == 0)
        {
            return true;
        }

        foreach (var field in input.Split(','))
        {
            var value = field.Trim();
            if (!IsCanonicalSid(value) || !identities.Add(value))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>Checks a starred revision-1 SID with decimal authority and bounded subauthorities.</summary>
    private static bool IsCanonicalSid(string value)
    {
        if (!value.StartsWith("*S-1-", StringComparison.Ordinal))
        {
            return false;
        }

        string[] parts = value[5..].Split('-');
        if (parts.Length is < 2 or > 16)
        {
            return false;
        }

        for (int i = 0; i < parts.Length; i++)
        {
            var part = parts[i];
            if (part.Length == 0 || (part.Length > 1 && part[0] == '0') ||
                !ulong.TryParse(part, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out ulong number) ||
                (i == 0 ? number > 281_474_976_710_655UL : number > uint.MaxValue))
            {
                return false;
            }
        }

        return true;
    }
}