namespace KyberNET.Testing.Unit.Keys;

using System.Linq;
using KyberNET.Constants;
using KyberNET.Exceptions;
using KyberNET.Hashing;
using KyberNET.Keys;
using Microsoft.VisualStudio.TestTools.UnitTesting;

public class KyberDecapsulationKeyTest
{
    private static KyberDecapsulationKey MakeValidDecapsulationKey(KyberParameter param)
    {
        var decryptionKeyBytes = KeyTestHelpers.MakeValidKeyBytes(param.DecryptionKeyLength);
        var encryptionKeyBytes = KeyTestHelpers.MakeValidKeyBytes(param.DecryptionKeyLength);
        var nttSeed = new byte[KyberConstants.N_BYTES];

        var decryptionKey = new KyberDecryptionKey(param, decryptionKeyBytes);
        var encryptionKey = new KyberEncryptionKey(param, encryptionKeyBytes, nttSeed);

        var hash = new SHA3_256().Digest(encryptionKey.FullBytes);
        var randomSeed = new byte[KyberConstants.N_BYTES];

        return new KyberDecapsulationKey(decryptionKey, encryptionKey, hash, randomSeed);
    }

    [TestClass]
    public class Constructor
        : KyberDecapsulationKeyTest
    {
        [TestMethod, TestCategory("Keys"), TestCategory("DecapsulationKey")]
        public void ConstructsWithValidHashForMlKem512()
        {
            // Act
            var key = MakeValidDecapsulationKey(KyberParameter.MlKem512);

            // Assert
            Assert.AreSame(KyberParameter.MlKem512, key.Parameter);
        }

        [TestMethod, TestCategory("Keys"), TestCategory("DecapsulationKey")]
        public void ConstructsWithValidHashForMlKem768()
        {
            // Act
            var key = MakeValidDecapsulationKey(KyberParameter.MlKem768);

            // Assert
            Assert.AreSame(KyberParameter.MlKem768, key.Parameter);
        }
    }

    [TestClass]
    public class FullBytes
        : KyberDecapsulationKeyTest
    {
        [TestMethod, TestCategory("Keys"), TestCategory("DecapsulationKey")]
        public void HasCorrectLength()
        {
            // Arrange
            var key = MakeValidDecapsulationKey(KyberParameter.MlKem512);

            // Act
            var full = key.FullBytes;

            // Assert
            Assert.AreEqual(KyberParameter.MlKem512.DecapsulationKeyLength, full.Length);
        }
    }

    [TestClass]
    public class FromBytes
        : KyberDecapsulationKeyTest
    {
        [TestMethod, TestCategory("Keys"), TestCategory("DecapsulationKey")]
        public void Roundtrips()
        {
            // Arrange
            var key = MakeValidDecapsulationKey(KyberParameter.MlKem768);
            var fullBytes = key.FullBytes;

            // Act
            var restored = KyberDecapsulationKey.FromBytes(fullBytes);

            // Assert
            CollectionAssert.AreEqual(fullBytes, restored.FullBytes);
        }

        [TestMethod, TestCategory("Keys"), TestCategory("DecapsulationKey")]
        public void ThrowsForInvalidLength()
        {
            // Act & Assert
            Assert.ThrowsExactly<UnsupportedKyberVariantException>(() => KyberDecapsulationKey.FromBytes(new byte[999]));
        }

        [TestMethod, TestCategory("Keys"), TestCategory("DecapsulationKey")]
        public void ThrowsWhenHashDoesNotMatchEncryptionKey()
        {
            // Arrange
            var param = KyberParameter.MlKem512;
            var fullBytes = MakeValidDecapsulationKey(param).FullBytes;
            fullBytes[param.DecryptionKeyLength + param.EncryptionKeyLength] ^= 0xFF; // first byte of the stored hash

            // Act
            var exception = Assert.ThrowsExactly<InvalidKyberKeyException>(() => KyberDecapsulationKey.FromBytes(fullBytes));

            // Assert
            Assert.AreEqual("Provided key may not be an ML-KEM key. Reason: Hash check failed! Invalid decapsulation key", exception.Message);
        }

        [TestMethod, TestCategory("Keys"), TestCategory("DecapsulationKey")]
        public void ThrowsForInvalidDecryptionKeyCoefficients()
        {
            // Arrange
            var fullBytes = MakeValidDecapsulationKey(KyberParameter.MlKem512).FullBytes;

            // sets the first coeff of the decryption key to Q (0xD01)
            fullBytes[0] = 0x01;
            fullBytes[1] = 0x0D;

            // Act
            var exception = Assert.ThrowsExactly<InvalidKyberKeyException>(() => KyberDecapsulationKey.FromBytes(fullBytes));

            // Assert
            Assert.Contains("Not modulus of 3329", exception.Message);
        }

        [TestMethod, TestCategory("Keys"), TestCategory("DecapsulationKey")]
        public void ThrowsForInvalidEncryptionKeyCoefficientsEvenWhenHashMatches()
        {
            // Arrange
            var param = KyberParameter.MlKem512;
            var fullBytes = MakeValidDecapsulationKey(param).FullBytes;
            var encryptionKey = fullBytes.AsSpan(param.DecryptionKeyLength, param.EncryptionKeyLength);

            // sets the first coeff of the embedded encryption key to Q (0xD01)
            encryptionKey[0] = 0x01;
            encryptionKey[1] = 0x0D;

            // stores the matching hash, so only the modulus check can reject the key
            new SHA3_256().Digest(encryptionKey).CopyTo(fullBytes, param.DecryptionKeyLength + param.EncryptionKeyLength);

            // Act
            var exception = Assert.ThrowsExactly<InvalidKyberKeyException>(() => KyberDecapsulationKey.FromBytes(fullBytes));

            // Assert
            Assert.Contains("Not modulus of 3329", exception.Message);
        }
    }

    [TestClass]
    public class Dispose
        : KyberDecapsulationKeyTest
    {
        [TestMethod, TestCategory("Keys"), TestCategory("DecapsulationKey")]
        public void ZeroesSensitiveFields()
        {
            // Arrange
            var key = MakeValidDecapsulationKey(KyberParameter.MlKem512);

            // Act
            key.Dispose();

            // Assert
            Assert.IsTrue(key.Hash.All(b => b == 0));
            Assert.IsTrue(key.RandomSeed.All(b => b == 0));
            Assert.IsTrue(key.Key.KeyBytes.All(b => b == 0));
        }

        [TestMethod, TestCategory("Keys"), TestCategory("DecapsulationKey")]
        public void IsSafeToCallTwice()
        {
            // Arrange
            var key = MakeValidDecapsulationKey(KyberParameter.MlKem768);

            // Act
            key.Dispose();
            key.Dispose();

            // Assert
            Assert.IsTrue(key.Hash.All(b => b == 0));
        }
    }
}