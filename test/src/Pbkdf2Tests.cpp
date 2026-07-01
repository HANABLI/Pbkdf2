/**
 * @file Pbkdf2Tests.cpp
 * @brief This is the implementation of the tests for the Pbkdf2 algorithm.
 * @copyright © 2026 by Hatem Nabli
 */

#include <Pbkdf2/Pbkdf2.hpp>
#include <Sha1/Sha1.hpp>
#include <Hmac/Hmac.hpp>
#include <gtest/gtest.h>

TEST(Pbkdf2Tests, Pbkdf2VectorTest) {
    struct TestVector
    {
        std::function<std::vector<uint8_t>(const std::vector<uint8_t>&,
                                           const std::vector<uint8_t>&)>
            prf;
        std::string password;
        std::vector<uint8_t> salt;
        size_t c;
        size_t dkLen;
        std::vector<uint8_t> expectedKey;
    };

    const std::vector<TestVector> testVectors{
        {
            Hmac::HmacBytesToBytesFunction(
                static_cast<std::vector<uint8_t> (*)(const std::vector<uint8_t>&)>(Sha1::Sha1Bytes),
                Sha1::SHA1_BLOCK_SIZE),
            "plnlrtfpijpuhqylxbgqiiyipieyxvfsavzgxbbcfusqkozwpngsyejqlmjsytrmd",
            std::vector<std::uint8_t>({
                0xA0,
                0x09,
                0xC1,
                0xA4,
                0x85,
                0x91,
                0x2C,
                0x6A,
                0xE6,
                0x30,
                0xD3,
                0xE7,
                0x44,
                0x24,
                0x0B,
                0x04,
            }),
            1000,
            16,
            std::vector<std::uint8_t>({
                0x17,
                0xEB,
                0x40,
                0x14,
                0xC8,
                0xC4,
                0x61,
                0xC3,
                0x00,
                0xE9,
                0xB6,
                0x15,
                0x18,
                0xB9,
                0xA1,
                0x8B,
            }),
        },
        {
            Hmac::HmacBytesToBytesFunction(
                static_cast<std::vector<uint8_t> (*)(const std::vector<uint8_t>&)>(Sha1::Sha1Bytes),
                Sha1::SHA1_BLOCK_SIZE),
            "password",
            std::vector<std::uint8_t>({
                0x73,
                0x61,
                0x6C,
                0x74,
            }),
            1,
            20,
            std::vector<std::uint8_t>({
                0x0C, 0x60, 0xC8, 0x0F, 0x96, 0x1F, 0x0E, 0x71, 0xF3, 0xA9,
                0xB5, 0x24, 0xAF, 0x60, 0x12, 0x06, 0x2F, 0xE0, 0x37, 0xA6,
            }),
        },
        {
            Hmac::HmacBytesToBytesFunction(
                static_cast<std::vector<uint8_t> (*)(const std::vector<uint8_t>&)>(Sha1::Sha1Bytes),
                Sha1::SHA1_BLOCK_SIZE),
            "password",
            std::vector<std::uint8_t>({
                0x73,
                0x61,
                0x6C,
                0x74,
            }),
            2,
            20,
            std::vector<std::uint8_t>({
                0xEA, 0x6C, 0x01, 0x4D, 0xC7, 0x2D, 0x6F, 0x8C, 0xCD, 0x1E,
                0xD9, 0x2A, 0xCE, 0x1D, 0x41, 0xF0, 0xD8, 0xDE, 0x89, 0x57,
            }),
        },
    };
    size_t i = 0;
    for (const auto& testVector : testVectors)
    {
        const auto passwordBytes =
            std::vector<uint8_t>(testVector.password.begin(), testVector.password.end());
        const auto derivedKey = Pbkdf2::Pbkdf2(testVector.prf, passwordBytes, testVector.salt,
                                               testVector.c, testVector.dkLen);
        EXPECT_EQ(derivedKey, testVector.expectedKey) << "Test vector " << i << " failed.";
        ++i;
    }
}
