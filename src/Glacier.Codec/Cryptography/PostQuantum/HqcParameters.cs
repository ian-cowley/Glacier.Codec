namespace Glacier.Codec.Cryptography.PostQuantum;

using System;

/// <summary>
/// Parameter set descriptor for HQC Round-4 (2024-02-23 / PQClean) Hamming Quasi-Cyclic KEMs
/// (HQC-128, HQC-192, and HQC-256).
/// </summary>
internal sealed class HqcParameters
{
    public const int ParamM = 8;
    public const int GfMulOrder = 255;
    public const int SeedBytes = 40;
    public const int SaltBytes = 16;
    public const int SharedSecretBytes = 64;

    public int N { get; }
    public int N1 { get; }
    public int N2 { get; }
    public int N1N2 { get; }
    public int K { get; }
    public int Delta { get; }
    public int G { get; }
    public int Fft { get; }
    public int Omega { get; }
    public int OmegaR { get; }
    public int OmegaE { get; }
    public ulong RedMask { get; }

    public int PublicKeyBytes { get; }
    public int SecretKeyBytes { get; }
    public int CiphertextBytes { get; }

    public int VecNSizeBytes { get; }
    public int VecN1N2SizeBytes { get; }
    public int VecNSize64 { get; }
    public int VecN1N2Size64 { get; }
    public int Multiplicity { get; }

    public byte[] RsPolyCoefs { get; }
    public uint[] MVal { get; }
    public ushort[] AlphaIjPow { get; } // Flattened [2 * Delta, N1 - 1]

    public static HqcParameters Hqc128 { get; } = new(
        n: 17669, n1: 46, n2: 384, k: 16, delta: 15, g: 31, fft: 4,
        omega: 66, omegaR: 75, omegaE: 75, redMask: 0x1FUL,
        publicKeyBytes: 2249, secretKeyBytes: 2305, ciphertextBytes: 4433,
        rsPolyCoefs: [89, 69, 153, 116, 176, 117, 111, 75, 73, 233, 242, 233, 65, 210, 21, 139, 103, 173, 67, 118, 105, 210, 174, 110, 74, 69, 228, 82, 255, 181, 1]);

    public static HqcParameters Hqc192 { get; } = new(
        n: 35851, n1: 56, n2: 640, k: 24, delta: 16, g: 33, fft: 5,
        omega: 100, omegaR: 114, omegaE: 114, redMask: 0x7FFUL,
        publicKeyBytes: 4522, secretKeyBytes: 4586, ciphertextBytes: 8978,
        rsPolyCoefs: [45, 216, 239, 24, 253, 104, 27, 40, 107, 50, 163, 210, 227, 134, 224, 158, 119, 13, 158, 1, 238, 164, 82, 43, 15, 232, 246, 142, 50, 189, 29, 232, 1]);

    public static HqcParameters Hqc256 { get; } = new(
        n: 57637, n1: 90, n2: 640, k: 32, delta: 29, g: 59, fft: 5,
        omega: 131, omegaR: 149, omegaE: 149, redMask: 0x1FFFFFFFFFUL,
        publicKeyBytes: 7245, secretKeyBytes: 7317, ciphertextBytes: 14421,
        rsPolyCoefs: [49, 167, 49, 39, 200, 121, 124, 91, 240, 63, 148, 71, 150, 123, 87, 101, 32, 215, 159, 71, 201, 115, 97, 210, 186, 183, 141, 217, 123, 12, 31, 243, 180, 219, 152, 239, 99, 141, 4, 246, 191, 144, 8, 232, 47, 27, 141, 178, 130, 64, 124, 47, 39, 188, 216, 48, 199, 187, 1]);

    private HqcParameters(
        int n, int n1, int n2, int k, int delta, int g, int fft,
        int omega, int omegaR, int omegaE, ulong redMask,
        int publicKeyBytes, int secretKeyBytes, int ciphertextBytes,
        byte[] rsPolyCoefs)
    {
        N = n;
        N1 = n1;
        N2 = n2;
        N1N2 = n1 * n2;
        K = k;
        Delta = delta;
        G = g;
        Fft = fft;
        Omega = omega;
        OmegaR = omegaR;
        OmegaE = omegaE;
        RedMask = redMask;
        PublicKeyBytes = publicKeyBytes;
        SecretKeyBytes = secretKeyBytes;
        CiphertextBytes = ciphertextBytes;

        VecNSizeBytes = (n + 7) / 8;
        VecN1N2SizeBytes = (N1N2 + 7) / 8;
        VecNSize64 = (n + 63) / 64;
        VecN1N2Size64 = (N1N2 + 63) / 64;
        Multiplicity = (n2 + 127) / 128;

        RsPolyCoefs = rsPolyCoefs;

        MVal = new uint[omegaR];
        for (int i = 0; i < omegaR; i++)
        {
            MVal[i] = (uint)((1UL << 32) / (ulong)(n - i));
        }

        int stride = n1 - 1;
        AlphaIjPow = new ushort[2 * delta * stride];
        for (int i = 0; i < 2 * delta; i++)
        {
            for (int j = 0; j < stride; j++)
            {
                AlphaIjPow[i * stride + j] = HqcGf256.GfExp[((i + 1) * (j + 1)) % GfMulOrder];
            }
        }
    }
}
