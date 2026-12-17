// <copyright file="Program.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Broker;

using System.Globalization;
using System.Resources;
using Hardening.Privileged;

/// <summary>
/// Minimal transient Windows UAC broker host. Until separately admitted, it exposes
/// no authenticated operation channel and cannot mutate security policy.
/// </summary>
internal static class Program
{
    private static readonly ResourceManager Messages = new("Hardening.Broker.Messages", typeof(Program).Assembly);

    private static int Main(string[] args)
    {
        if (args is ["--broker-self-check"])
        {
            BrokerAdmissionResult status = BrokerAdmissionGate.Assess(null);
            Console.WriteLine(Messages.GetString("SelfCheckBlocked", CultureInfo.CurrentUICulture));
            return status.Permitted ? 1 : 0;
        }

        Console.Error.WriteLine(Messages.GetString("OperationBlocked", CultureInfo.CurrentUICulture));
        return 3;
    }
}
