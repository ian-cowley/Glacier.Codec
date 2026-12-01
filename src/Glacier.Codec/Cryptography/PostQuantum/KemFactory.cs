namespace Glacier.Codec.Cryptography.PostQuantum;

using System;
using System.Diagnostics.CodeAnalysis;
using Glacier.Codec.Memory;

/// <summary>
/// Zero-reflection, Native AOT-compatible factory and registry for <see cref="IKeyEncapsulationMechanism"/> instances.
/// Enables wire-protocol crypto-agility across built-in post-quantum and hybrid KEMs.
/// </summary>
public static class KemFactory
{
    private static readonly KemAlgorithm[] s_supportedAlgorithms =
    [
        KemAlgorithm.MlKem768,
        KemAlgorithm.MlKem1024,
        KemAlgorithm.XWing,
        KemAlgorithm.MlKem1024X25519,
        KemAlgorithm.FrodoKem976Aes,
        KemAlgorithm.FrodoKem1344Aes,
        KemAlgorithm.Hqc128,
        KemAlgorithm.Hqc192,
        KemAlgorithm.Hqc256,
        KemAlgorithm.MlKem1024FrodoKem1344,
        KemAlgorithm.MlKem1024Hqc256
    ];

    /// <summary>All built-in KEM algorithms supported by <see cref="Create"/> (excludes <see cref="KemAlgorithm.CustomHybrid"/>).</summary>
    public static ReadOnlySpan<KemAlgorithm> SupportedAlgorithms => s_supportedAlgorithms;

    /// <summary>Composes two KEMs into a single hybrid <see cref="HybridKem"/>.</summary>
    public static HybridKem Combine(
        IKeyEncapsulationMechanism primary,
        IKeyEncapsulationMechanism secondary,
        ReadOnlySpan<byte> domainLabel = default)
        => new(primary, secondary, domainLabel);

    /// <summary>Resolves a singleton <see cref="IKeyEncapsulationMechanism"/> for the specified <paramref name="algorithm"/>.</summary>
    public static IKeyEncapsulationMechanism Create(KemAlgorithm algorithm)
    {
        if (!TryCreate(algorithm, out IKeyEncapsulationMechanism? kem))
        {
            throw new ArgumentOutOfRangeException(nameof(algorithm), algorithm, $"Unsupported or custom KEM algorithm: {algorithm}.");
        }

        return kem;
    }

    /// <summary>Attempts to resolve a singleton <see cref="IKeyEncapsulationMechanism"/> for <paramref name="algorithm"/>.</summary>
    public static bool TryCreate(KemAlgorithm algorithm, [NotNullWhen(true)] out IKeyEncapsulationMechanism? kem)
    {
        kem = algorithm switch
        {
            KemAlgorithm.MlKem768 => MlKemEngine.MlKem768,
            KemAlgorithm.MlKem1024 => MlKemEngine.MlKem1024,
            KemAlgorithm.XWing => XWing.Instance,
            KemAlgorithm.MlKem1024X25519 => HybridKem.MlKem1024X25519,
            KemAlgorithm.FrodoKem976Aes => FrodoKemEngine.FrodoKem976Aes,
            KemAlgorithm.FrodoKem1344Aes => FrodoKemEngine.FrodoKem1344Aes,
            KemAlgorithm.Hqc128 => HqcEngine.Hqc128,
            KemAlgorithm.Hqc192 => HqcEngine.Hqc192,
            KemAlgorithm.Hqc256 => HqcEngine.Hqc256,
            KemAlgorithm.MlKem1024FrodoKem1344 => HybridKem.MlKem1024FrodoKem1344,
            KemAlgorithm.MlKem1024Hqc256 => HybridKem.MlKem1024Hqc256,
            _ => null
        };

        return kem is not null;
    }

    /// <summary>Attempts to resolve a built-in <see cref="IKeyEncapsulationMechanism"/> by canonical name (case-insensitive).</summary>
    public static bool TryCreateByName(string? algorithmName, [NotNullWhen(true)] out IKeyEncapsulationMechanism? kem)
    {
        if (string.IsNullOrWhiteSpace(algorithmName))
        {
            kem = null;
            return false;
        }

        string trimmed = algorithmName.Trim();
        if (trimmed.Equals("ML-KEM-768", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Equals("MlKem768", StringComparison.OrdinalIgnoreCase))
        {
            kem = MlKemEngine.MlKem768;
            return true;
        }

        if (trimmed.Equals("ML-KEM-1024", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Equals("MlKem1024", StringComparison.OrdinalIgnoreCase))
        {
            kem = MlKemEngine.MlKem1024;
            return true;
        }

        if (trimmed.Equals("X-Wing", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Equals("XWing", StringComparison.OrdinalIgnoreCase))
        {
            kem = XWing.Instance;
            return true;
        }

        if (trimmed.Equals("ML-KEM-1024+X25519", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Equals("MlKem1024X25519", StringComparison.OrdinalIgnoreCase))
        {
            kem = HybridKem.MlKem1024X25519;
            return true;
        }

        if (trimmed.Equals("FrodoKEM-976-AES", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Equals("FrodoKem976Aes", StringComparison.OrdinalIgnoreCase))
        {
            kem = FrodoKemEngine.FrodoKem976Aes;
            return true;
        }

        if (trimmed.Equals("FrodoKEM-1344-AES", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Equals("FrodoKem1344Aes", StringComparison.OrdinalIgnoreCase))
        {
            kem = FrodoKemEngine.FrodoKem1344Aes;
            return true;
        }

        if (trimmed.Equals("HQC-128", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Equals("Hqc128", StringComparison.OrdinalIgnoreCase))
        {
            kem = HqcEngine.Hqc128;
            return true;
        }

        if (trimmed.Equals("HQC-192", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Equals("Hqc192", StringComparison.OrdinalIgnoreCase))
        {
            kem = HqcEngine.Hqc192;
            return true;
        }

        if (trimmed.Equals("HQC-256", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Equals("Hqc256", StringComparison.OrdinalIgnoreCase))
        {
            kem = HqcEngine.Hqc256;
            return true;
        }

        if (trimmed.Equals("ML-KEM-1024+FrodoKEM-1344-AES", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Equals("ML-KEM-1024+FrodoKEM-1344", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Equals("MlKem1024FrodoKem1344", StringComparison.OrdinalIgnoreCase))
        {
            kem = HybridKem.MlKem1024FrodoKem1344;
            return true;
        }

        if (trimmed.Equals("ML-KEM-1024+HQC-256", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Equals("MlKem1024Hqc256", StringComparison.OrdinalIgnoreCase))
        {
            kem = HybridKem.MlKem1024Hqc256;
            return true;
        }

        kem = null;
        return false;
    }

    /// <summary>Generates a <see cref="KemKeyPair"/> backed by <see cref="SecureMemory"/> for <paramref name="algorithm"/>.</summary>
    public static KemKeyPair CreateKeyPair(KemAlgorithm algorithm)
        => CreateKeyPair(Create(algorithm));

    /// <summary>Generates a <see cref="KemKeyPair"/> backed by <see cref="SecureMemory"/> for <paramref name="kem"/>.</summary>
    public static KemKeyPair CreateKeyPair(IKeyEncapsulationMechanism kem)
    {
        ArgumentNullException.ThrowIfNull(kem);

        var sk = new SecureMemory(kem.SecretKeySizeInBytes);
        try
        {
            byte[] pk = new byte[kem.PublicKeySizeInBytes];
            kem.GenerateKeyPair(pk, sk.Span);
            return new KemKeyPair(kem, pk, sk);
        }
        catch
        {
            sk.Dispose();
            throw;
        }
    }
}
