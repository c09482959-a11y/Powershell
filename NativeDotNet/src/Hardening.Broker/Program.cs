// <copyright file="Program.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Broker;

using System.Globalization;
using System.Resources;

/// <summary>
/// Minimal transient Windows UAC broker host. Until separately admitted, it exposes
/// no authenticated operation channel and cannot mutate security policy.
/// </summary>
internal static class Program
{
    private static readonly ResourceManager Messages = new("Hardening.Broker.Messages", typeof(Program).Assembly);

    private static async Task<int> Main(string[] args)
    {
        if (args is ["--broker-self-check"])
        {
            BrokerAdmissionResult status = BrokerAdmissionGate.Assess(null);
            Console.WriteLine(Messages.GetString("SelfCheckBlocked", CultureInfo.CurrentUICulture));
            return status.Permitted ? 1 : 0;
        }

        if (args is ["--inspect-request-stdin"])
        {
            // Diagnostic transport only: stdin carries untrusted caller intent.
            // Even structurally valid requests must return operation DENIED.
            // No filesystem path is opened with elevated broker privileges.
            using Stream input = Console.OpenStandardInput();
            BrokerAdmissionResult inspection = await BrokerRequestIngress
                .InspectAsync(input, CancellationToken.None)
                .ConfigureAwait(false);
            await Console.Error.WriteLineAsync(Messages.GetString("OperationBlocked", CultureInfo.CurrentUICulture)).ConfigureAwait(false);
            return inspection.Permitted ? 1 : 3;
        }

        await Console.Error.WriteLineAsync(Messages.GetString("OperationBlocked", CultureInfo.CurrentUICulture)).ConfigureAwait(false);
        return 3;
    }
}
