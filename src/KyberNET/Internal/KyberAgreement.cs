namespace KyberNET.Internal;

using System.Buffers;
using Constants;
using Exceptions;
using Hashing;
using Infrastructure;
using Keys;

internal static class KyberAgreement
{
    private static KyberCipherText ToCipherText(KyberEncryptionKey encryptionKey, byte[] plainText, byte[] randomness)
    {
        var parameter = encryptionKey.Parameter;
        var k = parameter.K;

        var nttKeyVector = new int[k][];
        var matrix = new int[k][][];
        var randomnessVector = new int[k][];
        var noiseVector = new int[k][];
        int[]? constantTerm = null;
        int[]? noiseTerm = null;
        int[]? mu = null;
        int[][]? coefficients = null;

        for (var i = 0; i < k; i++)
        {
            matrix[i] = new int[k][];
        }

        try
        {
            constantTerm = PolyPool.Rent();
            Array.Clear(constantTerm, 0, KyberConstants.N);

            var prfLength1 = (KyberConstants.N >> 2) * parameter.Eta1;
            var prfLength2 = (KyberConstants.N >> 2) * parameter.Eta2;
            
            Span<byte> prfBuf = stackalloc byte[Math.Max(prfLength1, prfLength2)];

            for (var i = 0; i < k; i++)
            {
                nttKeyVector[i] = Encoding.FastByteDecode(
                    encryptionKey.KeyBytes,
                    12,
                    i * KyberConstants.ENCODE_SIZE,
                    KyberConstants.ENCODE_SIZE);

                Encoding.VectorToMontVector(nttKeyVector[i]);

                Sampling.Prf(parameter.Eta1, randomness, (byte)i, prfBuf[..prfLength1]);
                randomnessVector[i] = Sampling.SamplePolyCBD(parameter.Eta1, prfBuf[..prfLength1]);

                PolyMath.Ntt(randomnessVector[i]);

                PolyMath.MultiplyNttsAddInto(constantTerm, randomnessVector[i], nttKeyVector[i]);

                Sampling.Prf(parameter.Eta2, randomness, (byte)(i + k), prfBuf[..prfLength2]);
                noiseVector[i] = Sampling.SamplePolyCBD(parameter.Eta2, prfBuf[..prfLength2]);

                for (var j = 0; j < k; j++)
                {
                    matrix[i][j] = Sampling.SampleNTT(Sampling.Xof(encryptionKey.NttSeed, (byte)j, (byte)i));
                }
            }

            PolyMath.InverseNtt(constantTerm);

            Sampling.Prf(parameter.Eta2, randomness, (byte)(k * 2), prfBuf[..prfLength2]);
            noiseTerm = Sampling.SamplePolyCBD(parameter.Eta2, prfBuf[..prfLength2]);

            PolyMath.VectorAdd(constantTerm, noiseTerm);

            mu = Encoding.ExpandMu(plainText);

            PolyMath.VectorAdd(constantTerm, mu);

            var encodedTerms = new byte[KyberConstants.N_BYTES * parameter.Dv];
            Encoding.CompressAndEncodeInto(encodedTerms, 0, constantTerm, parameter.Dv);

            coefficients = PolyMath.NttMatrixVectorDot(matrix, randomnessVector, true);
            var encodedCoefficients = new byte[KyberConstants.N_BYTES * (parameter.Du * k)];

            for (var i = 0; i < k; i++)
            {
                PolyMath.InverseNtt(coefficients[i]);
                PolyMath.VectorAdd(coefficients[i], noiseVector[i]);

                Encoding.CompressAndEncodeInto(
                    encodedCoefficients,
                    i * KyberConstants.N_BYTES * parameter.Du,
                    coefficients[i],
                    parameter.Du);
            }

            return new KyberCipherText(parameter, encodedCoefficients, encodedTerms);
        }
        finally
        {
            if (constantTerm != null)
            {
                PolyPool.Return(constantTerm);
            }

            if (noiseTerm != null)
            {
                PolyPool.Return(noiseTerm);
            }

            if (mu != null)
            {
                PolyPool.Return(mu);
            }

            for (var i = 0; i < k; i++)
            {
                if (nttKeyVector[i] != null)
                {
                    PolyPool.Return(nttKeyVector[i]);
                }

                if (randomnessVector[i] != null)
                {
                    PolyPool.Return(randomnessVector[i]);
                }

                if (noiseVector[i] != null)
                {
                    PolyPool.Return(noiseVector[i]);
                }

                if (coefficients?[i] != null)
                {
                    PolyPool.Return(coefficients[i]);
                }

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
            }
        }
    }

    internal static byte[] FromCipherText(KyberDecryptionKey decryptionKey, KyberCipherText cipherText)
    {
        if (decryptionKey.Parameter != cipherText.Parameter)
        {
            throw new MismatchingKyberVariantException();
        }

        var parameter = cipherText.Parameter;

        var secretVector = Encoding.FastByteDecodeFlat(decryptionKey.KeyBytes, 12);
        var secretVectorLength = decryptionKey.KeyBytes.Length * 8 / 12;
        
        int[]? constantTerms = null;
        int[]? subtraction = null;

        try
        {
            Encoding.VectorToMontVector(secretVector, secretVectorLength);

            constantTerms = Encoding.FastByteDecode(cipherText.EncodedTerms, parameter.Dv);

            Encoding.Decompress(constantTerms, parameter.Dv);
            Encoding.VectorToMontVector(constantTerms);

            subtraction = PolyPool.Rent();

            for (var i = 0; i < parameter.K; i++)
            {
                var coefficients = Encoding.FastByteDecode(
                    cipherText.EncodedCoefficients,
                    parameter.Du,
                    i * KyberConstants.N_BYTES * parameter.Du,
                    KyberConstants.N_BYTES * parameter.Du);

                try
                {
                    Encoding.Decompress(coefficients, parameter.Du);
                    Encoding.VectorToMontVector(coefficients);

                    PolyMath.Ntt(coefficients);

                    PolyMath.MultiplyNttsInto(subtraction, secretVector, coefficients, i * KyberConstants.N);
                    PolyMath.InverseNtt(subtraction);

                    for (var j = 0; j < KyberConstants.N; j++)
                    {
                        constantTerms[j] -= subtraction[j];
                    }
                }
                finally
                {
                    PolyPool.Return(coefficients);
                }
            }

            var result = new byte[KyberConstants.N_BYTES];

            Encoding.CompressAndEncodeInto(result, 0, constantTerms, 1);

            return result;
        }
        finally
        {
            Array.Clear(secretVector, 0, secretVectorLength);
            ArrayPool<int>.Shared.Return(secretVector, clearArray: false);

            if (constantTerms != null)
            {
                PolyPool.Return(constantTerms);
            }

            if (subtraction != null)
            {
                PolyPool.Return(subtraction);
            }
        }
    }

    internal static KyberEncapsulationResult Encapsulate(KyberEncapsulationKey encapsulationKey, byte[] plainText)
    {
        if (Subtle.IsAllZero(plainText))
        {
            throw new RandomBitGenerationException();
        }

        var encapsulationKeyHash = new SHA3_256().Digest(encapsulationKey.Key.FullBytes);

        var sha512 = new SHA3_512();
        sha512.Update(plainText);
        sha512.Update(encapsulationKeyHash);
        var sharedKeyAndRandomness = sha512.Digest();

        var randomness = sharedKeyAndRandomness[KyberConstants.SECRET_KEY_LENGTH..];

        var cipherText = ToCipherText(encapsulationKey.Key, plainText, randomness);

        Array.Clear(plainText, 0, plainText.Length);
        Array.Clear(randomness, 0, randomness.Length);

        var sharedKey = sharedKeyAndRandomness[..KyberConstants.SECRET_KEY_LENGTH];
        Array.Clear(sharedKeyAndRandomness, 0, sharedKeyAndRandomness.Length);

        var result = new KyberEncapsulationResult(sharedKey, cipherText);

        // the result holds its own copy of the shared key
        Array.Clear(sharedKey, 0, sharedKey.Length);

        return result;
    }

    internal static byte[] Decapsulate(KyberDecapsulationKey decapsulationKey, KyberCipherText cipherText)
    {
        if (decapsulationKey.Parameter != cipherText.Parameter)
        {
            throw new MismatchingKyberVariantException();
        }

        var recoveredPlainText = FromCipherText(decapsulationKey.Key, cipherText);

        var sha512 = new SHA3_512();
        sha512.Update(recoveredPlainText);
        sha512.Update(decapsulationKey.Hash);
        var decapsulationHash = sha512.Digest();

        var ctBytes = cipherText.FullBytes;

        var shake = new SHAKE256();
        shake.Update(decapsulationKey.RandomSeed);
        shake.Update(ctBytes);
        var secretKeyRejection = shake.Digest();

        var secretKeyCandidate = decapsulationHash[..KyberConstants.SECRET_KEY_LENGTH];
        var randomness = decapsulationHash[KyberConstants.SECRET_KEY_LENGTH..];

        var regeneratedCipherText = ToCipherText(decapsulationKey.EncryptionKey, recoveredPlainText, randomness);

        Array.Clear(recoveredPlainText, 0, recoveredPlainText.Length);
        Array.Clear(decapsulationHash, 0, decapsulationHash.Length);
        Array.Clear(randomness, 0, randomness.Length);

        var regeneratedCtBytes = regeneratedCipherText.FullBytes;
        var condition = Subtle.Compare(ctBytes, regeneratedCtBytes);

        // Select returns a new array, so clearing both inputs leaves the result intact
        var sharedKey = Subtle.Select(condition, secretKeyCandidate, secretKeyRejection);

        Array.Clear(secretKeyCandidate, 0, secretKeyCandidate.Length);
        Array.Clear(secretKeyRejection, 0, secretKeyRejection.Length);

        return sharedKey;
    }
}