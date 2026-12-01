namespace Glacier.Codec.Cryptography.PostQuantum;

/// <summary>
/// Stable wire identifiers for post-quantum and hybrid Key Encapsulation Mechanisms (KEMs).
/// </summary>
public enum KemAlgorithm : byte
{
    /// <summary>NIST FIPS 203 ML-KEM-768 (Module-LWE, NIST Level 3).</summary>
    MlKem768 = 1,

    /// <summary>NIST FIPS 203 ML-KEM-1024 (Module-LWE, NIST Level 5).</summary>
    MlKem1024 = 2,

    /// <summary>X-Wing hybrid KEM (ML-KEM-768 + X25519 via SHA3-256).</summary>
    XWing = 3,

    /// <summary>NIST Level 5 hybrid KEM (ML-KEM-1024 + X25519 via domain-separated SHA3-256).</summary>
    MlKem1024X25519 = 4,

    /// <summary>User-composed or classical-component <see cref="IKeyEncapsulationMechanism"/> without a built-in wire ID.</summary>
    CustomHybrid = 255
}
