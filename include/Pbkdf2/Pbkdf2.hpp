#ifndef PBKDF2_HPP
#define PBKDF2_HPP

/**
 * @file Pbkdf2.hpp
 * @brief this is the declaration of the Passwoed based Key derivation function 2
 * @copyright © 2026 by Hatem Nabli.
 */

#include <stdint.h>
#include <stddef.h>
#include <vector>
#include <functional>

namespace Pbkdf2
{
    /**
     * This function implement the Pbkdf2 (Passwoed based Key derivation function 2)
     * regarding to the RFC2898: https://datatracker.ietf.org/doc/html/rfc2898.
     *
     * @param[in] prf
     *      This is the psudo name function to use to hash and itarate to generate the key.
     * @param[in] password
     *      This is the password from which a derived key is generated.
     * @param[in] salt
     *      This is the salt to use in the hadh function.
     * @param[in] c
     *      This is the number of iterations to use in the algorithm.
     * @param[in] dkLen
     *      This is the length of the generated derived key.
     * @return
     *      The generated derived key is returned.
     */
    std::vector<uint8_t> Pbkdf2(std::function<std::vector<uint8_t>(const std::vector<uint8_t>&,
                                                                   const std::vector<uint8_t>&)>
                                    prf,
                                const std::vector<uint8_t>& password,
                                const std::vector<uint8_t>& salt, size_t c, size_t dkLen);
}  // namespace Pbkdf2
#endif /* PBKDF2_HPP */