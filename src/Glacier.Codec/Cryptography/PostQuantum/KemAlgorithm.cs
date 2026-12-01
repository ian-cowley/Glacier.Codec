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

    /// <summary>Unstructured-lattice FrodoKEM-976-AES (NIST Level 3).</summary>
    FrodoKem976Aes = 5,

    /// <summary>Unstructured-lattice FrodoKEM-1344-AES (NIST Level 5).</summary>
    FrodoKem1344Aes = 6,

    /// <summary>Code-based HQC-128 (NIST Level 1).</summary>
    Hqc128 = 7,

    /// <summary>Code-based HQC-192 (NIST Level 3).</summary>
    Hqc192 = 8,

    /// <summary>Code-based HQC-256 (NIST Level 5).</summary>
    Hqc256 = 9,

    /// <summary>Dual-PQC structured + unstructured lattice hybrid (ML-KEM-1024 + FrodoKEM-1344-AES).</summary>
    MlKem1024FrodoKem1344 = 10,

    /// <summary>Dual-PQC lattice + code-based hybrid with zero shared hardness assumptions (ML-KEM-1024 + HQC-256).</summary>
    MlKem1024Hqc256 = 11,

    /// <summary>User-composed or classical-component <see cref="IKeyEncapsulationMechanism"/> without a built-in wire ID.</summary>
    CustomHybrid = 255
}
