namespace KyberNET.Testing.Benchmark;

using BenchmarkDotNet.Attributes;
using KyberNET.Keys;
using MlKem512Api = KyberNET.Api.MlKem512;
using MlKem768Api = KyberNET.Api.MlKem768;
using MlKem1024Api = KyberNET.Api.MlKem1024;

[MemoryDiagnoser]
public class KeyImportBenchmark
{
    private byte[] encapsulationKey512 = null!;
    private byte[] encapsulationKey768 = null!;
    private byte[] encapsulationKey1024 = null!;
    private byte[] decapsulationKey512 = null!;
    private byte[] decapsulationKey768 = null!;
    private byte[] decapsulationKey1024 = null!;

    [GlobalSetup]
    public void Setup()
    {
        var keyPair512 = MlKem512Api.GenerateKeyPair();
        var keyPair768 = MlKem768Api.GenerateKeyPair();
        var keyPair1024 = MlKem1024Api.GenerateKeyPair();

        encapsulationKey512 = keyPair512.EncapsulationKey.FullBytes;
        encapsulationKey768 = keyPair768.EncapsulationKey.FullBytes;
        encapsulationKey1024 = keyPair1024.EncapsulationKey.FullBytes;

        decapsulationKey512 = keyPair512.DecapsulationKey.FullBytes;
        decapsulationKey768 = keyPair768.DecapsulationKey.FullBytes;
        decapsulationKey1024 = keyPair1024.DecapsulationKey.FullBytes;
    }

    [Benchmark]
    public KyberEncapsulationKey EncapsulationKey512() => KyberEncapsulationKey.FromBytes(encapsulationKey512);

    [Benchmark]
    public KyberEncapsulationKey EncapsulationKey768() => KyberEncapsulationKey.FromBytes(encapsulationKey768);

    [Benchmark]
    public KyberEncapsulationKey EncapsulationKey1024() => KyberEncapsulationKey.FromBytes(encapsulationKey1024);

    [Benchmark]
    public KyberDecapsulationKey DecapsulationKey512() => KyberDecapsulationKey.FromBytes(decapsulationKey512);

    [Benchmark]
    public KyberDecapsulationKey DecapsulationKey768() => KyberDecapsulationKey.FromBytes(decapsulationKey768);

    [Benchmark]
    public KyberDecapsulationKey DecapsulationKey1024() => KyberDecapsulationKey.FromBytes(decapsulationKey1024);
}