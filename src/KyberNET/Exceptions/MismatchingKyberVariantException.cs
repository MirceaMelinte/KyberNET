namespace KyberNET.Exceptions;

/// <summary>
/// Thrown when a key and a ciphertext belong to different ML-KEM parameter sets
/// </summary>
public sealed class MismatchingKyberVariantException()
    : Exception("The ML-KEM variants do not match");