// <copyright file="JournalBoundedStreamContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Reflection;
using Xunit;

/// <summary>Independently proves fail-closed bounded journal reads, including simulated EOF races.</summary>
public sealed class JournalBoundedStreamContracts
{
    private static readonly MethodInfo ReadMethod =
        typeof(JournalFileStore).GetMethod("ReadBoundedSnapshot", BindingFlags.NonPublic | BindingFlags.Static)
        ?? throw new MissingMethodException("The bounded read guard must remain available to qualification.");

    /// <summary>Rejects an extra byte appearing after a previously observed length.</summary>
    /// <param name="kind">Which independently qualified envelope boundary is tested.</param>
    [Theory]
    [InlineData("Journal")]
    [InlineData("Original")]
    public void AppendedBytesCannotBypassTheReadLengthGuard(string kind)
    {
        var shape = Shape(kind);
        byte[] payload = Payload(shape.Minimum + 1);
        using var stream = new ReportedLengthStream(payload, shape.Minimum);
        var failure = Assert.Throws<TargetInvocationException>(() => Read(stream, shape));
        var cause = Assert.IsType<InvalidDataException>(failure.InnerException);
        Assert.Equal(shape.LengthChanged, cause.Message);
    }

    /// <summary>Valid immutable contents must remain byte-for-byte unchanged.</summary>
    /// <param name="kind">The envelope boundary.</param>
    [Theory]
    [InlineData("Journal")]
    [InlineData("Original")]
    public void ExactLengthReturnsAnUnalteredSnapshot(string kind)
    {
        var shape = Shape(kind);
        byte[] expected = Payload(shape.Minimum);
        using var stream = new ReportedLengthStream(expected, shape.Minimum);
        Assert.Equal(expected, Assert.IsType<byte[]>(Read(stream, shape)));
    }

    /// <summary>Incomplete data cannot masquerade as the declared length.</summary>
    /// <param name="kind">The envelope boundary.</param>
    [Theory]
    [InlineData("Journal")]
    [InlineData("Original")]
    public void TruncatedContentsCannotBeAccepted(string kind)
    {
        var shape = Shape(kind);
        using var stream = new ReportedLengthStream(Payload(shape.Minimum - 1), shape.Minimum);
        var failure = Assert.Throws<TargetInvocationException>(() => Read(stream, shape));
        Assert.IsType<EndOfStreamException>(failure.InnerException);
    }

    /// <summary>Rejects both undersized and oversized claims prior to allocation.</summary>
    /// <param name="kind">The envelope boundary.</param>
    /// <param name="overMaximum">Whether to exercise the maximum or minimum boundary.</param>
    [Theory]
    [InlineData("Journal", false)]
    [InlineData("Journal", true)]
    [InlineData("Original", false)]
    [InlineData("Original", true)]
    public void OutOfRangeClaimFailsBeforeReading(string kind, bool overMaximum)
    {
        var shape = Shape(kind);
        long claimed = overMaximum ? (long)shape.Maximum + 1 : shape.Minimum - 1;
        using var stream = new ReportedLengthStream([7], claimed);
        var failure = Assert.Throws<TargetInvocationException>(() => Read(stream, shape));
        var cause = Assert.IsType<InvalidDataException>(failure.InnerException);
        Assert.Equal(shape.InvalidLength, cause.Message);
        Assert.Equal(0, stream.Position);
    }

    private static object? Read(Stream stream, BoundaryShape shape) =>
        ReadMethod.Invoke(
            null,
            [stream, shape.Minimum, shape.Maximum, shape.InvalidLength, shape.LengthChanged]);

    private static BoundaryShape Shape(string kind) => kind switch
    {
        "Journal" => new(64, 500064, "Invalid journal file length.", "Journal length changed."),
        "Original" => new(
            100,
            (16 * 1024 * 1024) + 92,
            "Invalid encrypted original length.",
            "Stored original length changed."),
        _ => throw new ArgumentOutOfRangeException(nameof(kind)),
    };

    private static byte[] Payload(int size) =>
        Enumerable.Range(0, size).Select(value => (byte)(value % 251)).ToArray();

    private sealed record BoundaryShape(int Minimum, int Maximum, string InvalidLength, string LengthChanged);

    private sealed class ReportedLengthStream(byte[] content, long reportedLength)
        : MemoryStream(content, writable: false)
    {
        public override long Length => reportedLength;
    }
}
