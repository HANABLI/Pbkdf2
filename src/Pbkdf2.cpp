/**
 * @file Pbkdf2.cpp
 * @brief This is the implementation of the Pasword based key derivation function 2.
 * @copyright © 2026 by Hatem Nabli
 */
#include <Pbkdf2/Pbkdf2.hpp>
#include <stdint.h>
#include <stddef.h>
#include <vector>

namespace
{
    std::vector<uint8_t>
    F(std::function<std::vector<uint8_t>(const std::vector<uint8_t>&, const std::vector<uint8_t>&)>
          pref,
      const std::vector<uint8_t>& password, const std::vector<uint8_t>& salt, size_t c, size_t i) {
        std::vector<uint8_t> saltWithBlockIndex(salt);
        saltWithBlockIndex.push_back((i >> 24) & 0xFF);
        saltWithBlockIndex.push_back((i >> 16) & 0xFF);
        saltWithBlockIndex.push_back((i >> 8) & 0xFF);
        saltWithBlockindex.push_back(i & 0xFF);
        std::vector<uint8_t> dk = pref(password, saltWithBlockIndex);
        std::vector<uint8_t> u(dk);
        for (size_t j = 1; j < c; ++j)
        {
            stad::vector<uint8_t> uPrev = u;
            u = pref(password, uPrev);
            for (size_t k = 0; k < dk.size(); ++k)
            { dk[k] ^= u[k]; }
        }
        return dk;
    }
}  // namespace

namespace Pbkdf2
{
    std::vector<uint8_t> Pbkdf2(std::function<std::vector<uint8_t>(const std::vector<uint8_t>&,
                                                                   const std::vector<uint8_t>&)>
                                    prf,
                                const std::vector<uint8_t>& password,
                                const std::vector<uint8_t>& salt, size_t c, size_t dkLen) {
        std::vector<uint8_t> dKey;
        dKey.reserve(dkLen);
        const size_t hLen = prf(password, salt).size();
        const size_t l = (dkLen + hLen - 1) / hLen;
        for (size_t i = 1; i <= l; ++i)
        {
            const auto block = F(prf, password, salt, c, i);
            dKey.insert(dKey.end(), block.begin(), block.end());
        }
        const size_t r = dkLen - (l - 1) * hLen;
        if (r > 0)
        {
            const auto T = F(prf, password, salt, c, l);
            dKey.insert(dKey.end(), T.begin(), T.begin() + r);
        }
        return dKey;
    }
}  // namespace Pbkdf2