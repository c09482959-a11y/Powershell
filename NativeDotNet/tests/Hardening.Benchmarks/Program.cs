// <copyright file="Program.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Benchmarks;

using BenchmarkDotNet.Running;
using Hardening.BenchmarkWorkloads;

/// <summary>Starts the framework runner for read-only benchmark workloads.</summary>
internal static class Program
{
    private static void Main(string[] args)
    {
        BenchmarkSwitcher.FromAssembly(typeof(NativeBenchmarks).Assembly).Run(args);
    }
}
