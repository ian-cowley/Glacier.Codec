namespace Glacier.Codec.Benchmarks;

using System;
using System.Linq;
using BenchmarkDotNet.Running;

public static class Program
{
    public static int Main(string[] args)
    {
        Console.WriteLine("====================================================================================");
        Console.WriteLine("      GLACIER.CODEC BENCHMARK & FLEET CERTIFICATION SUITE (.NET 10 / Native AOT)    ");
        Console.WriteLine("====================================================================================");

        bool strict = args.Contains("--strict") || args.Contains("--assert-zero-alloc");
        bool quick = args.Contains("--quick");
        string? directFilter = GetArgValue(args, "--direct-filter");
        string? jsonPath = GetArgValue(args, "--json");

        if (args.Contains("--fast") || args.Contains("--direct") || args.Contains("--verify") || strict || directFilter is not null)
        {
            return DirectBenchmarkRunner.RunAll(strict, quick, directFilter, jsonPath);
        }

        Console.WriteLine("\n[Running BenchmarkDotNet Switcher]");
        string[] benchmarkArgs = args.Where(a => a != "--benchmark").ToArray();
        BenchmarkSwitcher.FromAssembly(typeof(Program).Assembly).Run(benchmarkArgs);
        return 0;
    }

    private static string? GetArgValue(string[] args, string flag)
    {
        for (int i = 0; i < args.Length - 1; i++)
        {
            if (string.Equals(args[i], flag, StringComparison.OrdinalIgnoreCase))
            {
                return args[i + 1];
            }
        }
        return null;
    }
}
