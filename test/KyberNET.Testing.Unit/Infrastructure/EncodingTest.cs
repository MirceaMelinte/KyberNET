namespace KyberNET.Testing.Unit.Infrastructure;

using KyberNET.Constants;
using KyberNET.Exceptions;
using KyberNET.Infrastructure;
using Microsoft.VisualStudio.TestTools.UnitTesting;

public class EncodingTest
{
    [TestClass]
    public class Decompress
        : EncodingTest
    {
        [TestMethod, TestCategory("Encoding"), TestCategory("Decompress")]
        public void DecompressesZeroToZero()
        {
            // Arrange
            var coefficients = new int[] { 0 };

            // Act
            Encoding.Decompress(coefficients, 4);

            // Assert
            Assert.AreEqual(0, coefficients[0]);
        }

        [TestMethod, TestCategory("Encoding"), TestCategory("Decompress")]
        public void DecompressesMaxValueForBitSize()
        {
            // Arrange
            var coefficients = new int[] { 1 };

            // Act
            Encoding.Decompress(coefficients, 1);

            // Assert
            Assert.AreEqual((KyberConstants.Q + 1) >> 1, coefficients[0]);
        }

        [TestMethod, TestCategory("Encoding"), TestCategory("Decompress")]
        public void DecompressesKnownValuesForBitSize4()
        {
            // Arrange
            var coefficients = new int[] { 0, 1, 7, 15 };
            var expected = new int[]
            {
                (KyberConstants.Q * 0 + 8) >> 4,
                (KyberConstants.Q * 1 + 8) >> 4,
                (KyberConstants.Q * 7 + 8) >> 4,
                (KyberConstants.Q * 15 + 8) >> 4
            };

            // Act
            Encoding.Decompress(coefficients, 4);

            // Assert
            for (var i = 0; i < coefficients.Length; i++)
                Assert.AreEqual(expected[i], coefficients[i]);
        }

        [TestMethod, TestCategory("Encoding"), TestCategory("Decompress")]
        public void MutatesArrayInPlace()
        {
            // Arrange
            var coefficients = new int[] { 5, 10 };
            var original = (int[])coefficients.Clone();

            // Act
            Encoding.Decompress(coefficients, 4);

            // Assert
            Assert.AreNotEqual(original[0], coefficients[0]);
            Assert.AreNotEqual(original[1], coefficients[1]);
        }
    }

    [TestClass]
    public class FastByteDecodeAndByteEncodeInto
        : EncodingTest
    {
        private const int RInverse = 169; // 2^-16 mod Q

        // value * R^-1 mod Q in [0, Q), worked out without the library's own reductions
        private static int FromMontgomeryForm(int value)
        {
            var residue = ((value % KyberConstants.Q) + KyberConstants.Q) % KyberConstants.Q;

            return residue * RInverse % KyberConstants.Q;
        }

        [TestMethod, TestCategory("Encoding"), TestCategory("FastByteDecode")]
        public void RoundTrips12BitCoefficients()
        {
            // Arrange
            var bitSize = 12;
            var poly = new int[KyberConstants.N];

            for (var i = 0; i < poly.Length; i++)
            {
                poly[i] = ModMath.ToMontgomeryForm(i % KyberConstants.Q);
            }

            var encodedLength = KyberConstants.N * bitSize / 8;
            var encoded = new byte[encodedLength];

            // Act
            Encoding.ByteEncodeInto(encoded, 0, poly);
            var decoded = Encoding.FastByteDecode(encoded, bitSize);

            // Assert
            Assert.AreEqual(KyberConstants.N, decoded.Length);
            for (var i = 0; i < poly.Length; i++)
            {
                var expected = ModMath.BarrettReduce(ModMath.MontgomeryReduce(poly[i]));
                Assert.AreEqual(expected, decoded[i], $"Mismatch at index {i}");
            }
        }

        [TestMethod, TestCategory("Encoding"), TestCategory("FastByteDecode")]
        public void RoundTripsNegativeAndUnreducedCoefficients()
        {
            // Arrange
            var bitSize = 12;
            var poly = new int[KyberConstants.N];

            // 4001 * i - 500_000 runs from -500,000 to 520,255, far outside [0, Q) on both sides
            for (var i = 0; i < poly.Length; i++)
            {
                poly[i] = (4001 * i) - 500_000;
            }

            var encoded = new byte[KyberConstants.ENCODE_SIZE];

            // Act
            Encoding.ByteEncodeInto(encoded, 0, poly);
            var decoded = Encoding.FastByteDecode(encoded, bitSize);

            // Assert
            for (var i = 0; i < poly.Length; i++)
            {
                Assert.AreEqual(FromMontgomeryForm(poly[i]), decoded[i], $"Mismatch at index {i}");
            }
        }

        [TestMethod, TestCategory("Encoding"), TestCategory("ByteEncodeInto")]
        public void PacksTwoCoefficientsIntoThreeBytes()
        {
            // Arrange
            var poly = new int[KyberConstants.N];
            poly[0] = ModMath.ToMontgomeryForm(0x123);
            poly[1] = ModMath.ToMontgomeryForm(0x456);
            poly[KyberConstants.N - 2] = ModMath.ToMontgomeryForm(0xABC);
            poly[KyberConstants.N - 1] = ModMath.ToMontgomeryForm(0xCDE);

            var encoded = new byte[KyberConstants.ENCODE_SIZE];

            // Act
            Encoding.ByteEncodeInto(encoded, 0, poly);

            // Assert
            CollectionAssert.AreEqual(new byte[] { 0x23, 0x61, 0x45 }, encoded[..3]);
            CollectionAssert.AreEqual(new byte[] { 0xBC, 0xEA, 0xCD }, encoded[^3..]);
            Assert.IsTrue(encoded[3..^3].All(b => b == 0));
        }

        [TestMethod, TestCategory("Encoding"), TestCategory("ByteEncodeInto")]
        public void EncodesOnlyFirstNCoefficientsOfLongerArray()
        {
            // Arrange
            var pooled = new int[KyberConstants.N * 4];

            for (var i = 0; i < pooled.Length; i++)
            {
                pooled[i] = ModMath.ToMontgomeryForm((i * 7 + 3) % KyberConstants.Q);
            }

            var exact = pooled[..KyberConstants.N];
            var expected = new byte[KyberConstants.ENCODE_SIZE];
            Encoding.ByteEncodeInto(expected, 0, exact);

            // filler bytes on both sides show where the encoder wrote
            var destIndex = 5;
            var buffer = new byte[destIndex + KyberConstants.ENCODE_SIZE + 5];
            Array.Fill(buffer, (byte)0xA5);

            // Act
            Encoding.ByteEncodeInto(buffer, destIndex, pooled);

            // Assert
            CollectionAssert.AreEqual(expected, buffer[destIndex..^5]);
            Assert.IsTrue(buffer[..destIndex].All(b => b == 0xA5));
            Assert.IsTrue(buffer[^5..].All(b => b == 0xA5));
        }

        [TestMethod, TestCategory("Encoding"), TestCategory("FastByteDecode")]
        public void DecodesWithOffset()
        {
            // Arrange
            var bitSize = 12;
            var poly = new int[KyberConstants.N];
            poly[0] = ModMath.ToMontgomeryForm(100);
            poly[1] = ModMath.ToMontgomeryForm(200);

            var buffer = new byte[2 + KyberConstants.ENCODE_SIZE]; // 2 padding + one polynomial
            Encoding.ByteEncodeInto(buffer, 2, poly);

            // Act
            var decoded = Encoding.FastByteDecode(buffer, bitSize, offset: 2, length: 3);

            // Assert
            Assert.AreEqual(2, decoded.Length);
            Assert.AreEqual(100, decoded[0]);
            Assert.AreEqual(200, decoded[1]);
        }

        [TestMethod, TestCategory("Encoding"), TestCategory("FastByteDecode")]
        public void Decodes1BitValues()
        {
            // Arrange
            var bytes = new byte[] { 0xAA };
            var bitSize = 1;

            // Act
            var decoded = Encoding.FastByteDecode(bytes, bitSize);

            // Assert
            CollectionAssert.AreEqual(new[] { 0, 1, 0, 1, 0, 1, 0, 1 }, decoded);
        }

        [TestMethod, TestCategory("Encoding"), TestCategory("FastByteDecode")]
        public void Decodes4BitValues()
        {
            // Arrange
            var bytes = new byte[] { 0xA3 };
            var bitSize = 4;

            // Act
            var decoded = Encoding.FastByteDecode(bytes, bitSize);

            // Assert
            Assert.AreEqual(2, decoded.Length);
            Assert.AreEqual(3, decoded[0]);  // low nibble
            Assert.AreEqual(10, decoded[1]); // high nibble
        }
    }

    [TestClass]
    public class FastModuloCheck
        : EncodingTest
    {
        private const int KeyLength = 1152; // ML-KEM-768 decryption key
        private const int CoefficientCount = KeyLength * 8 / 12;

        // first and second coeff of the first 3-byte group, then of last group of the key
        private static readonly int[] Positions = [0, 1, CoefficientCount - 2, CoefficientCount - 1];

        private static byte[] MakeKeyBytes(int position, int value)
        {
            var bytes = new byte[KeyLength];
            var offset = position / 2 * 3;

            if (position % 2 == 0)
            {
                bytes[offset] = (byte)value;
                bytes[offset + 1] = (byte)(value >> 8);
            }
            else
            {
                bytes[offset + 1] = (byte)(value << 4);
                bytes[offset + 2] = (byte)(value >> 4);
            }

            return bytes;
        }

        [TestMethod, TestCategory("Encoding"), TestCategory("FastModuloCheck")]
        public void AcceptsQMinusOneInFirstAndLastGroup()
        {
            foreach (var position in Positions)
            {
                // Arrange
                var bytes = MakeKeyBytes(position, KyberConstants.Q - 1);

                // Act
                Encoding.FastModuloCheck(bytes);

                // Assert
                Assert.AreEqual(KyberConstants.Q - 1, Encoding.FastByteDecode(bytes, 12)[position], $"coefficient {position}");
            }
        }

        [TestMethod, TestCategory("Encoding"), TestCategory("FastModuloCheck")]
        public void ThrowsForQInFirstAndLastGroup()
        {
            foreach (var position in Positions)
            {
                // Arrange
                var bytes = MakeKeyBytes(position, KyberConstants.Q);

                // Act & Assert
                Assert.ThrowsExactly<InvalidKyberKeyException>(() => Encoding.FastModuloCheck(bytes), $"coefficient {position}");
            }
        }

        [TestMethod, TestCategory("Encoding"), TestCategory("FastModuloCheck")]
        public void ThrowsFor4095InFirstAndLastGroup()
        {
            foreach (var position in Positions)
            {
                // Arrange
                var bytes = MakeKeyBytes(position, 4095);

                // Act & Assert
                Assert.ThrowsExactly<InvalidKyberKeyException>(() => Encoding.FastModuloCheck(bytes), $"coefficient {position}");
            }
        }

        [TestMethod, TestCategory("Encoding"), TestCategory("FastModuloCheck")]
        public void AcceptsWhenEveryCoefficientIsQMinusOne()
        {
            // Arrange
            var bytes = new byte[KeyLength];

            // two coeffs of Q - 1 (0xD00) pack into the bytes 00 0D D0
            for (var i = 0; i < bytes.Length; i += 3)
            {
                bytes[i] = 0x00;
                bytes[i + 1] = 0x0D;
                bytes[i + 2] = 0xD0;
            }

            // Act
            Encoding.FastModuloCheck(bytes);

            // Assert
            Assert.IsTrue(Encoding.FastByteDecode(bytes, 12).All(coefficient => coefficient == KyberConstants.Q - 1));
        }

        [TestMethod, TestCategory("Encoding"), TestCategory("FastModuloCheck")]
        public void ThrowsWithModulusMessage()
        {
            // Arrange
            var bytes = MakeKeyBytes(0, KyberConstants.Q);

            // Act
            var exception = Assert.ThrowsExactly<InvalidKyberKeyException>(() => Encoding.FastModuloCheck(bytes));

            // Assert
            Assert.AreEqual("Provided key may not be an ML-KEM key. Reason: Not modulus of 3329", exception.Message);
        }
    }

    [TestClass]
    public class CompressAndEncodeIntoTest
        : EncodingTest
    {
        [TestMethod, TestCategory("Encoding"), TestCategory("CompressAndEncodeInto")]
        public void CompressesZeroToZero()
        {
            // Arrange
            var vector = new int[] { 0 };
            var output = new byte[1];

            // Act
            Encoding.CompressAndEncodeInto(output, 0, vector, 4);

            // Assert
            Assert.AreEqual(0, output[0] & 0x0F);
        }

        [TestMethod, TestCategory("Encoding"), TestCategory("CompressAndEncodeInto")]
        public void CompressesKnownValueWithBitSize4()
        {
            // Arrange
            var qHalf = KyberConstants.Q_HALF;
            var montQHalf = ModMath.ToMontgomeryForm(qHalf);
            var vector = new int[2];
            vector[0] = montQHalf;
            vector[1] = 0;
            var output = new byte[1]; // 2 coefficients * 4 bits = 1 byte

            // Act
            Encoding.CompressAndEncodeInto(output, 0, vector, 4);

            // Assert
            var compressed0 = output[0] & 0x0F;
            var expected = ((16 * ModMath.MontgomeryReduce(montQHalf)) + KyberConstants.Q_HALF) / KyberConstants.Q;
            Assert.AreEqual(expected & 0x0F, compressed0);
        }

        [TestMethod, TestCategory("Encoding"), TestCategory("CompressAndEncodeInto")]
        public void MatchesRoundedQuotientForEveryCoefficientAndBitSize()
        {
            var bitSizes = new[] { 1, 4, 5, 10, 11 };

            foreach (var bitSize in bitSizes)
            {
                // Arrange
                var vector = new int[KyberConstants.Q + 7];

                for (var x = 0; x < KyberConstants.Q; x++)
                {
                    vector[x] = ModMath.ToMontgomeryForm(x);
                }

                var output = new byte[vector.Length * bitSize / 8];

                // Act
                Encoding.CompressAndEncodeInto(output, 0, vector, bitSize);
                var compressed = Encoding.FastByteDecode(output, bitSize);

                // Assert
                for (var x = 0; x < KyberConstants.Q; x++)
                {
                    // 2^d * x / q rounded to nearest, modulo 2^d
                    var expected = (((x << (bitSize + 1)) + KyberConstants.Q) / (2 * KyberConstants.Q)) & ((1 << bitSize) - 1);
                    Assert.AreEqual(expected, compressed[x], $"bitSize {bitSize}, x = {x}");
                }
            }
        }
    }

    [TestClass]
    public class ExpandMuTest
        : EncodingTest
    {
        [TestMethod, TestCategory("Encoding"), TestCategory("ExpandMu")]
        public void AllZeroBytesProducesAllZeros()
        {
            // Arrange
            var bytes = new byte[] { 0x00 };

            // Act
            var result = Encoding.ExpandMu(bytes);

            // Assert
            Assert.AreEqual(8, result.Length);

            for (var i = 0; i < 8; i++)
            {
                Assert.AreEqual(0, result[i]);
            }
        }

        [TestMethod, TestCategory("Encoding"), TestCategory("ExpandMu")]
        public void AllOneBitsProducesConstant()
        {
            // Arrange
            var bytes = new byte[] { 0xFF };
            var expectedValue = ModMath.ToMontgomeryForm(KyberConstants.Q_HALF + 1);

            // Act
            var result = Encoding.ExpandMu(bytes);

            // Assert
            Assert.AreEqual(8, result.Length);

            for (var i = 0; i < 8; i++)
            {
                Assert.AreEqual(expectedValue, result[i]);
            }
        }

        [TestMethod, TestCategory("Encoding"), TestCategory("ExpandMu")]
        public void SingleBitSetExpandsCorrectly()
        {
            // Arrange
            var bytes = new byte[] { 0x01 };
            var expectedValue = ModMath.ToMontgomeryForm(KyberConstants.Q_HALF + 1);

            // Act
            var result = Encoding.ExpandMu(bytes);

            // Assert
            Assert.AreEqual(expectedValue, result[0]);

            for (var i = 1; i < 8; i++)
            {
                Assert.AreEqual(0, result[i]);
            }
        }

        [TestMethod, TestCategory("Encoding"), TestCategory("ExpandMu")]
        public void OutputLengthIsEightTimesInputLength()
        {
            // Arrange
            var bytes = new byte[32];

            // Act
            var result = Encoding.ExpandMu(bytes);

            // Assert
            Assert.AreEqual(256, result.Length);
        }
    }

    [TestClass]
    public class VectorToMontVectorTest
        : EncodingTest
    {
        [TestMethod, TestCategory("Encoding"), TestCategory("VectorToMontVector")]
        public void ConvertsZeroToZero()
        {
            // Arrange
            var vector = new int[] { 0 };

            // Act
            Encoding.VectorToMontVector(vector);

            // Assert
            Assert.AreEqual(0, vector[0]);
        }

        [TestMethod, TestCategory("Encoding"), TestCategory("VectorToMontVector")]
        public void ConvertsAndReducesInPlace()
        {
            // Arrange
            var vector = new int[] { 1, 100, KyberConstants.Q - 1 };
            var expected = new int[3];

            for (var i = 0; i < 3; i++)
            {
                expected[i] = ModMath.BarrettReduce(ModMath.ToMontgomeryForm(vector[i]));
            }

            // Act
            Encoding.VectorToMontVector(vector);

            // Assert
            for (var i = 0; i < 3; i++)
                Assert.AreEqual(expected[i], vector[i]);
        }

        [TestMethod, TestCategory("Encoding"), TestCategory("VectorToMontVector")]
        public void ResultsAreInReducedRange()
        {
            // Arrange
            var vector = new int[] { 0, 1, 1000, 3000, KyberConstants.Q - 1 };

            // Act
            Encoding.VectorToMontVector(vector);

            // Assert
            for (var i = 0; i < vector.Length; i++)
            {
                Assert.IsTrue(vector[i] >= 0, $"Negative value at index {i}");
                Assert.IsTrue(vector[i] <= 2 * KyberConstants.Q, $"Too large at index {i}");
            }
        }
    }

    [TestClass]
    public class MultiplyNttsWithOffset
        : EncodingTest
    {
        [TestMethod, TestCategory("PolyMath"), TestCategory("MultiplyNtts")]
        public void OffsetZeroMatchesNoOffsetOverload()
        {
            // Arrange
            var ntt1 = new int[KyberConstants.N];
            var ntt2 = new int[KyberConstants.N];

            for (var i = 0; i < KyberConstants.N; i++)
            {
                ntt1[i] = ModMath.ToMontgomeryForm((i * 7 + 3) % KyberConstants.Q);
                ntt2[i] = ModMath.ToMontgomeryForm((i * 11 + 5) % KyberConstants.Q);
            }

            // Act
            var resultNoOffset = PolyMath.MultiplyNtts(ntt1, ntt2);
            var resultZeroOffset = PolyMath.MultiplyNtts(ntt1, ntt2, 0);

            // Assert
            for (var i = 0; i < KyberConstants.N; i++)
            {
                Assert.AreEqual(resultNoOffset[i], resultZeroOffset[i], $"Mismatch at index {i}");
            }
        }

        [TestMethod, TestCategory("PolyMath"), TestCategory("MultiplyNtts")]
        public void OffsetShiftsReadsFromFirstArray()
        {
            // Arrange
            var ntt1 = new int[KyberConstants.N * 2];
            var ntt2 = new int[KyberConstants.N];

            for (var i = 0; i < KyberConstants.N; i++)
            {
                ntt1[i] = ModMath.ToMontgomeryForm((i * 3) % KyberConstants.Q);
                ntt1[i + KyberConstants.N] = ModMath.ToMontgomeryForm((i * 13 + 7) % KyberConstants.Q);
                ntt2[i] = ModMath.ToMontgomeryForm((i * 5 + 1) % KyberConstants.Q);
            }

            // Act
            var resultWithOffset = PolyMath.MultiplyNtts(ntt1, ntt2, KyberConstants.N);

            // Build the second half as a standalone array and multiply without offset
            var ntt1SecondHalf = new int[KyberConstants.N];

            for (var i = 0; i < KyberConstants.N; i++)
            {
                ntt1SecondHalf[i] = ntt1[i + KyberConstants.N];
            }

            var resultDirect = PolyMath.MultiplyNtts(ntt1SecondHalf, ntt2);

            // Assert
            for (var i = 0; i < KyberConstants.N; i++)
            {
                Assert.AreEqual(resultDirect[i], resultWithOffset[i], $"Mismatch at index {i}");
            }
        }
    }
}