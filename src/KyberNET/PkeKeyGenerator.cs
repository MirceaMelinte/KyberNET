namespace KyberNET;

using Constants;
using Hashing;
using Infrastructure;
using Keys;

internal static class PkeKeyGenerator
{
    internal static KyberPKEKeyPair Generate(KyberParameter parameter, byte[] seed)
    {
        var sha512 = new SHA3_512();
        sha512.Update(seed);
        sha512.Update((byte)parameter.K);
        var seeds = sha512.Digest();

        Array.Clear(seed, 0, seed.Length);

        var nttSeed = new byte[32];
        var cbdSeed = new byte[32];

        Buffer.BlockCopy(seeds, 0, nttSeed, 0, 32);
        Buffer.BlockCopy(seeds, 32, cbdSeed, 0, 32);

        Array.Clear(seeds, 0, seeds.Length);

        var k = parameter.K;
        var matrix = new int[k][][];
        var secretVector = new int[k][];
        var noiseVector = new int[k][];
        int[][]? systemVector = null;

        for (var i = 0; i < k; i++)
        {
            matrix[i] = new int[k][];
        }

        try
        {
            var decryptionKeyBytes = new byte[parameter.DecryptionKeyLength];
            
            var prfLength = (KyberConstants.N >> 2) * parameter.Eta1;
            Span<byte> prfBuf = stackalloc byte[prfLength];

            for (var i = 0; i < k; i++)
            {
                for (var j = 0; j < k; j++)
                {
                    matrix[i][j] = Sampling.SampleNTT(Sampling.Xof(nttSeed, (byte)j, (byte)i));
                }

                Sampling.Prf(parameter.Eta1, cbdSeed, (byte)i, prfBuf);
                secretVector[i] = Sampling.SamplePolyCBD(parameter.Eta1, prfBuf);

                PolyMath.Ntt(secretVector[i]);

                Encoding.ByteEncodeInto(decryptionKeyBytes, i * KyberConstants.ENCODE_SIZE, secretVector[i]);

                Sampling.Prf(parameter.Eta1, cbdSeed, (byte)(i + k), prfBuf);
                noiseVector[i] = Sampling.SamplePolyCBD(parameter.Eta1, prfBuf);

                PolyMath.Ntt(noiseVector[i]);
            }

            Array.Clear(cbdSeed, 0, cbdSeed.Length);

            systemVector = PolyMath.NttMatrixVectorDot(matrix, secretVector, false);

            PolyMath.VectorAdd(systemVector, noiseVector);

            var encryptionKeyBytes = new byte[parameter.EncryptionKeyLength - 32];

            for (var i = 0; i < k; i++)
            {
                Encoding.ByteEncodeInto(encryptionKeyBytes, i * KyberConstants.ENCODE_SIZE, systemVector[i]);
            }

            return new KyberPKEKeyPair(
                new KyberEncryptionKey(parameter, encryptionKeyBytes, nttSeed),
                new KyberDecryptionKey(parameter, decryptionKeyBytes));
        }
        finally
        {
            for (var i = 0; i < k; i++)
            {
                if (matrix[i] != null)
                {
                    for (var j = 0; j < k; j++)
                    {
                        if (matrix[i][j] != null)
                        {
                            PolyPool.Return(matrix[i][j]);
                        }
                    }
                }

                if (secretVector[i] != null)
                {
                    PolyPool.Return(secretVector[i]);
                }

                if (noiseVector[i] != null)
                {
                    PolyPool.Return(noiseVector[i]);
                }

                if (systemVector?[i] != null)
                {
                    PolyPool.Return(systemVector[i]);
                }
            }
        }
    }
}