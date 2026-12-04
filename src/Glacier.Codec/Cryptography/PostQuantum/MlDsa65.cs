namespace Glacier.Codec.Cryptography.PostQuantum;

using System;

/// <summary>
/// Convenience static entry points for NIST FIPS 204 ML-DSA-65 (NIST Security Level 3).
/// </summary>
public static class MlDsa65
{
    public const int PublicKeyBytes = 1_952;
    public const int SecretKeyBytes = 4_032;
    public const int SignatureBytes = 3_309;

    public static MlDsaEngine Instance => MlDsaEngine.MlDsa65;

    public static void GenerateKeyPair(Span<byte> publicKey, Span<byte> secretKey)
        => MlDsaEngine.MlDsa65.GenerateKeyPair(publicKey, secretKey);

    public static void Sign(ReadOnlySpan<byte> secretKey, ReadOnlySpan<byte> message, Span<byte> signature, ReadOnlySpan<byte> context = default)
        => MlDsaEngine.MlDsa65.Sign(secretKey, message, signature, context);

    public static void SignDeterministic(ReadOnlySpan<byte> secretKey, ReadOnlySpan<byte> message, Span<byte> signature, ReadOnlySpan<byte> context = default)
        => MlDsaEngine.MlDsa65.SignDeterministic(secretKey, message, signature, context);

    public static bool Verify(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> context = default)
        => MlDsaEngine.MlDsa65.Verify(publicKey, message, signature, context);
}
