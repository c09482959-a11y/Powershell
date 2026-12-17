// <copyright file="LegacyXmlShape.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Persistence;

using System.Xml.Linq;

// Read-only structure validation; no state or restoration authority.

/// <summary>Provides read-only validation of supported legacy XML structure.</summary>
internal static class LegacyXmlShape
{
    /// <summary>Requires exactly one element in the supplied sequence.</summary>
    /// <param name="elements">The element sequence.</param>
    /// <param name="error">The error message for an invalid count.</param>
    /// <returns>The sole element.</returns>
    internal static XElement RequireOne(IEnumerable<XElement> elements, string error)
    {
        var firstTwo = elements.Take(2).ToArray();
        if (firstTwo.Length != 1)
        {
            throw new InvalidDataException(error);
        }

        return firstTwo[0];
    }

    /// <summary>Checks the document against the supported XML nesting limit.</summary>
    /// <param name="document">The parsed XML document.</param>
    internal static void ValidateDepth(XDocument document)
    {
        const int maximumDepth = 64;
        foreach (var element in document.Descendants())
        {
            int depth = 1;
            for (var parent = element.Parent; parent is not null; parent = parent.Parent)
            {
                if (++depth > maximumDepth)
                {
                    throw new InvalidDataException("State XML nesting exceeds the supported limit.");
                }
            }
        }
    }
}
