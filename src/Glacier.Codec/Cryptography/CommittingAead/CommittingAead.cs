namespace Glacier.Codec.Cryptography.CommittingAead;

using System;
using System.Runtime.CompilerServices;

/// <summary>
/// Static convenience entry point for BLAKE3 CMT-1 key-committing AEAD encryption and decryption.
/// </summary>
public static class CommittingAead
{
    public const int KeySize = CommittingAeadCipher.KeySize;
    public const int TagSize = CommittingAeadCipher.TagSize;

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void Encrypt(
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> plaintext,
        Span<byte> ciphertext,
        Span<byte> tag,
        ReadOnlySpan<byte> associatedData = default,
        CommittingAeadAlgorithm algorithm = CommittingAeadAlgorithm.Aes256GcmSiv)
    {
        CommittingAeadCipher.EncryptBlock(key, nonce, plaintext, ciphertext, tag, associatedData, algorithm);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool Decrypt(
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag,
        Span<byte> plaintext,
        ReadOnlySpan<byte> associatedData = default,
        CommittingAeadAlgorithm algorithm = CommittingAeadAlgorithm.Aes256GcmSiv)
    {
        return CommittingAeadCipher.DecryptBlock(key, nonce, ciphertext, tag, plaintext, associatedData, algorithm);
    }
}
