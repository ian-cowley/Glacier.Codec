namespace Glacier.Codec.Cryptography.PostQuantum;

using System;
using System.Diagnostics.CodeAnalysis;
using Glacier.Codec.Memory;

/// <summary>
/// Zero-reflection, Native AOT-compatible factory and registry for <see cref="ISignatureAlgorithm"/> instances.
/// </summary>
public static class SignatureFactory
{
    private static readonly SignatureAlgorithm[] s_supportedAlgorithms =
    [
        SignatureAlgorithm.MlDsa65,
        SignatureAlgorithm.MlDsa87,
        SignatureAlgorithm.SlhDsaShake128f,
        SignatureAlgorithm.SlhDsaShake256f,
        SignatureAlgorithm.SlhDsaShake256s,
        SignatureAlgorithm.MlDsa87SlhDsaShake256s
    ];

    public static ReadOnlySpan<SignatureAlgorithm> SupportedAlgorithms => s_supportedAlgorithms;

    public static HybridSignature Combine(
        ISignatureAlgorithm primary,
        ISignatureAlgorithm secondary,
        ReadOnlySpan<byte> domainLabel = default)
        => new(primary, secondary, domainLabel);

    public static ISignatureAlgorithm Create(SignatureAlgorithm algorithm)
    {
        if (!TryCreate(algorithm, out ISignatureAlgorithm? engine))
        {
            throw new ArgumentOutOfRangeException(nameof(algorithm), algorithm, $"Unsupported or custom signature algorithm: {algorithm}.");
        }

        return engine;
    }

    public static bool TryCreate(SignatureAlgorithm algorithm, [NotNullWhen(true)] out ISignatureAlgorithm? engine)
    {
        engine = algorithm switch
        {
            SignatureAlgorithm.MlDsa65 => MlDsaEngine.MlDsa65,
            SignatureAlgorithm.MlDsa87 => MlDsaEngine.MlDsa87,
            SignatureAlgorithm.SlhDsaShake128f => SlhDsaShakeEngine.SlhDsaShake128f,
            SignatureAlgorithm.SlhDsaShake256f => SlhDsaShakeEngine.SlhDsaShake256f,
            SignatureAlgorithm.SlhDsaShake256s => SlhDsaShakeEngine.SlhDsaShake256s,
            SignatureAlgorithm.MlDsa87SlhDsaShake256s => HybridSignature.MlDsa87SlhDsaShake256s,
            _ => null
        };

        return engine is not null;
    }

    public static bool TryCreateByName(string? algorithmName, [NotNullWhen(true)] out ISignatureAlgorithm? engine)
    {
        if (string.IsNullOrWhiteSpace(algorithmName))
        {
            engine = null;
            return false;
        }

        string trimmed = algorithmName.Trim();
        if (trimmed.Equals("ML-DSA-65", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Equals("MlDsa65", StringComparison.OrdinalIgnoreCase))
        {
            engine = MlDsaEngine.MlDsa65;
            return true;
        }

        if (trimmed.Equals("ML-DSA-87", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Equals("MlDsa87", StringComparison.OrdinalIgnoreCase))
        {
            engine = MlDsaEngine.MlDsa87;
            return true;
        }

        if (trimmed.Equals("SLH-DSA-SHAKE-128f", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Equals("SlhDsaShake128f", StringComparison.OrdinalIgnoreCase))
        {
            engine = SlhDsaShakeEngine.SlhDsaShake128f;
            return true;
        }

        if (trimmed.Equals("SLH-DSA-SHAKE-256f", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Equals("SlhDsaShake256f", StringComparison.OrdinalIgnoreCase))
        {
            engine = SlhDsaShakeEngine.SlhDsaShake256f;
            return true;
        }

        if (trimmed.Equals("SLH-DSA-SHAKE-256s", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Equals("SlhDsaShake256s", StringComparison.OrdinalIgnoreCase))
        {
            engine = SlhDsaShakeEngine.SlhDsaShake256s;
            return true;
        }

        if (trimmed.Equals("ML-DSA-87+SLH-DSA-SHAKE-256s", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Equals("MlDsa87SlhDsaShake256s", StringComparison.OrdinalIgnoreCase))
        {
            engine = HybridSignature.MlDsa87SlhDsaShake256s;
            return true;
        }

        engine = null;
        return false;
    }

    public static SignatureKeyPair CreateKeyPair(
        SignatureAlgorithm algorithm = SignatureAlgorithm.MlDsa87SlhDsaShake256s)
        => CreateKeyPair(Create(algorithm));

    public static SignatureKeyPair CreateKeyPair(ISignatureAlgorithm engine)
    {
        ArgumentNullException.ThrowIfNull(engine);

        byte[] pk = new byte[engine.PublicKeySizeInBytes];
        var sk = new SecureMemory(engine.SecretKeySizeInBytes);
        try
        {
            engine.GenerateKeyPair(pk, sk.Span);
            return new SignatureKeyPair(engine, pk, sk);
        }
        catch
        {
            sk.Dispose();
            throw;
        }
    }
}
