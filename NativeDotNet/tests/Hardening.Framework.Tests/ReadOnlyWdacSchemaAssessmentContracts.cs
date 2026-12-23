// <copyright file="ReadOnlyWdacSchemaAssessmentContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Text;
using Xunit;

/// <summary>Contains read-only tests for read only wdac schema assessment contracts.</summary>
public sealed class ReadOnlyWdacSchemaAssessmentContracts
{
    private const string Schema = """
        <xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"
          targetNamespace="urn:schemas-microsoft-com:sipolicy" elementFormDefault="qualified">
          <xs:element name="SiPolicy">
            <xs:complexType><xs:sequence>
              <xs:element name="Rules"><xs:complexType><xs:sequence>
                <xs:element name="Rule" maxOccurs="8">
                  <xs:complexType><xs:sequence>
                    <xs:element name="Option" type="xs:string"/>
                  </xs:sequence></xs:complexType>
                </xs:element>
              </xs:sequence></xs:complexType></xs:element>
            </xs:sequence></xs:complexType>
          </xs:element>
        </xs:schema>
        """;

    private const string Valid = """
        <SiPolicy xmlns="urn:schemas-microsoft-com:sipolicy">
          <Rules><Rule><Option>Enabled:UMCI</Option></Rule></Rules>
        </SiPolicy>
        """;

    private const string Invalid = """
        <SiPolicy xmlns="urn:schemas-microsoft-com:sipolicy">
          <Rules><Rule><Option>Enabled:UMCI</Option><Option>Enabled:Audit Mode</Option></Rule></Rules>
        </SiPolicy>
        """;

    /// <summary>Verifies copied schema match cannot authorize policy.</summary>
    [Fact]
    public void CopiedSchemaMatchCannotAuthorizePolicy()
    {
        var result = Assess(Valid, Schema);
        Assert.True(result.SourceConforms);
        Assert.Equal(0, result.Errors);
        Assert.Equal(64, result.XmlSha256.Length);
        Assert.Equal(64, result.XsdSha256.Length);
        Assert.False(result.MayApply);
        Assert.False(result.SourceAuthenticated);
        Assert.False(result.EffectivePolicyKnown);
    }

    /// <summary>Verifies schema mismatch returns findings without authority.</summary>
    [Fact]
    public void SchemaMismatchReturnsFindingsWithoutAuthority()
    {
        var result = Assess(Invalid, Schema);
        Assert.False(result.SourceConforms);
        Assert.True(result.Errors > 0);
        Assert.False(result.MayApply);
    }

    /// <summary>Verifies empty copied schema fails closed.</summary>
    [Fact]
    public void EmptyCopiedSchemaFailsClosed() =>
        Assert.Throws<InvalidDataException>(() => Assess(Valid, string.Empty));

    /// <summary>Verifies invalid schema fails closed.</summary>
    [Fact]
    public void InvalidSchemaFailsClosed() =>
        Assert.Throws<InvalidDataException>(() => Assess(Valid, "<xs:schema"));

    /// <summary>Verifies oversized copied schema fails closed.</summary>
    [Fact]
    public void OversizedCopiedSchemaFailsClosed() =>
        Assert.Throws<InvalidDataException>(() => Assess(Valid, new string('X', 128_001)));

    /// <summary>Verifies oversized copied source fails closed.</summary>
    [Fact]
    public void OversizedCopiedSourceFailsClosed() =>
        Assert.Throws<InvalidDataException>(() => Assess(new string('X', 1_000_001), Schema));

    /// <summary>Verifies untrusted copied source with dtd fails closed.</summary>
    [Fact]
    public void UntrustedCopiedSourceWithDtdFailsClosed() =>
        Assert.Throws<InvalidDataException>(() => Assess(
            "<!DOCTYPE SiPolicy [<!ENTITY x 'data'>]>" + Valid, Schema));

    private static WdacSchemaAssessment Assess(string source, string schema) =>
        ReadOnlyWdacSchemaAssessment.Inspect(
            Encoding.UTF8.GetBytes(source), Encoding.UTF8.GetBytes(schema));
}
