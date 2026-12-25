namespace KyberNET.Keys;

using Constants;
using Infrastructure;

internal sealed class KyberDecryptionKey
    : IKyberPKEKey, IDisposable
{
    private bool disposed;

    public KyberParameter Parameter { get; }

    internal byte[] KeyBytes { get; }

    internal KyberDecryptionKey(KyberParameter parameter, byte[] keyBytes)
    {
        Parameter = parameter;
        KeyBytes = (byte[])keyBytes.Clone();
    }

    public byte[] FullBytes => (byte[])KeyBytes.Clone();

    public void WriteTo(Span<byte> destination) => KeyBytes.AsSpan().CopyTo(destination);

    public static KyberDecryptionKey FromBytes(byte[] bytes)
        => FromBytes(bytes.AsSpan());

    public static KyberDecryptionKey FromBytes(ReadOnlySpan<byte> bytes)
    {
        var parameter = KyberParameter.FindByDecryptionKeySize(bytes.Length);
        var keyBytes = bytes.ToArray();

        Encoding.FastModuloCheck(keyBytes);

        return new KyberDecryptionKey(parameter, keyBytes);
    }

    public void Dispose()
    {
        if (!disposed)
        {
            Array.Clear(KeyBytes, 0, KeyBytes.Length);
            
            disposed = true;
        }
    }
}