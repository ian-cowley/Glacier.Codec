namespace Glacier.Codec.Cryptography.PostQuantum;

using System;

/// <summary>
/// Convenience static entry points for NIST FIPS 204 ML-DSA-87 (NIST Security Level 5 / CNSA 2.0).
/// </summary>
public static class MlDsa87
{
    public const int PublicKeyBytes = 2_592;
    public const int SecretKeyBytes = 4_896;
    public const int SignatureBytes = 4_627;

    public static MlDsaEngine Instance => MlDsaEngine.MlDsa87;

    public static void GenerateKeyPair(Span<byte> publicKey, Span<byte> secretKey)
        => MlDsaEngine.MlDsa87.GenerateKeyPair(publicKey, secretKey);

    public static void Sign(ReadOnlySpan<byte> secretKey, ReadOnlySpan<byte> message, Span<byte> signature, ReadOnlySpan<byte> context = default)
        => MlDsaEngine.MlDsa87.Sign(secretKey, message, signature, context);

    public static void SignDeterministic(ReadOnlySpan<byte> secretKey, ReadOnlySpan<byte> message, Span<byte> signature, ReadOnlySpan<byte> context = default)
        => MlDsaEngine.MlDsa87.SignDeterministic(secretKey, message, signature, context);

    public static bool Verify(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> context = default)
        => MlDsaEngine.MlDsa87.Verify(publicKey, message, signature, context);
}
