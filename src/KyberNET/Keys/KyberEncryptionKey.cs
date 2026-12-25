namespace KyberNET.Keys;

using Constants;
using Infrastructure;

internal sealed class KyberEncryptionKey
    : IKyberPKEKey
{
    public KyberParameter Parameter { get; }

    internal byte[] KeyBytes { get; }
    internal byte[] NttSeed { get; }

    internal KyberEncryptionKey(KyberParameter parameter, byte[] keyBytes, byte[] nttSeed)
    {
        Parameter = parameter;
        KeyBytes = (byte[])keyBytes.Clone();
        NttSeed = (byte[])nttSeed.Clone();
    }

    public byte[] FullBytes
    {
        get
        {
            var output = new byte[Parameter.EncapsulationKeyLength];
            WriteTo(output);
            return output;
        }
    }

    public void WriteTo(Span<byte> destination)
    {
        KeyBytes.AsSpan().CopyTo(destination);
        NttSeed.AsSpan().CopyTo(destination[KeyBytes.Length..]);
    }

    public static KyberEncryptionKey FromBytes(byte[] bytes)
        => FromBytes(bytes.AsSpan());

    public static KyberEncryptionKey FromBytes(ReadOnlySpan<byte> bytes)
    {
        var parameter = KyberParameter.FindByEncryptionKeySize(bytes.Length);
        var keyLength = bytes.Length - KyberConstants.N_BYTES;
        var keyBytes = bytes[..keyLength].ToArray();

        Encoding.FastModuloCheck(keyBytes);

        return new KyberEncryptionKey(parameter, keyBytes, bytes[keyLength..].ToArray());
    }
}