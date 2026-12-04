namespace Glacier.Codec.Cryptography.PostQuantum;

/// <summary>
/// Stable wire identifiers for NIST FIPS 204 / FIPS 205 post-quantum and hybrid digital signatures.
/// </summary>
public enum SignatureAlgorithm : byte
{
    /// <summary>NIST FIPS 204 ML-DSA-65 (Module-LWE, NIST Security Level 3).</summary>
    MlDsa65 = 1,

    /// <summary>NIST FIPS 204 ML-DSA-87 (Module-LWE, NIST Security Level 5 / CNSA 2.0).</summary>
    MlDsa87 = 2,

    /// <summary>NIST FIPS 205 SLH-DSA-SHAKE-128f (Stateless Hash-Based, NIST Security Level 1, fast).</summary>
    SlhDsaShake128f = 3,

    /// <summary>NIST FIPS 205 SLH-DSA-SHAKE-256f (Stateless Hash-Based, NIST Security Level 5, fast).</summary>
    SlhDsaShake256f = 4,

    /// <summary>NIST FIPS 205 SLH-DSA-SHAKE-256s (Stateless Hash-Based, NIST Security Level 5 / CNSA 2.0, compact).</summary>
    SlhDsaShake256s = 5,

    /// <summary>Dual-assumption Level 5 hybrid combining lattice ML-DSA-87 + hash-based SLH-DSA-SHAKE-256s.</summary>
    MlDsa87SlhDsaShake256s = 6,

    /// <summary>User-composed <see cref="HybridSignature"/> without a built-in wire identifier.</summary>
    CustomHybrid = 255
}
