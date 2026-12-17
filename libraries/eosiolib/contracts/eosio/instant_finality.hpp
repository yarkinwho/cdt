#pragma once

#include "../../capi/eosio/types.h"
#include "../../core/eosio/crypto_bls_ext.hpp"

#include <string>
#include <vector>

/**
 * @defgroup instant_finality Instant_finality
 * @ingroup instant_finality
 * @ingroup contracts
 * @brief Defines C++ Instant Finality API
 */

namespace eosio {
    namespace internal_use_do_not_use {
        extern "C" {
            __attribute__((eosio_wasm_import))
            void set_finalizers( uint64_t packed_finalizer_format, const char* data, uint32_t len );

            __attribute__((eosio_wasm_import))
            int32_t verify_mldsa87_finalizer_key( uint64_t account, const char* public_key, uint32_t public_key_len,
                                                 const char* proof, uint32_t proof_len );

            __attribute__((eosio_wasm_import))
            int32_t verify_falcon1024_finalizer_key( uint64_t account, const char* public_key, uint32_t public_key_len,
                                                    const char* proof, uint32_t proof_len );
        } // extern "C"
    } //internal_use_do_not_use

    struct finalizer_authority {
        std::string           description;
        uint64_t              weight = 0;    // weight that this finalizer's vote has for meeting threshold
        std::vector<char>     public_key;    // Public key encoding selected by the finalizer format

        EOSLIB_SERIALIZE(finalizer_authority, (description)(weight)(public_key));
    };
    struct finalizer_policy {
        uint64_t                          threshold = 0;
        std::vector<finalizer_authority>  finalizers;

        EOSLIB_SERIALIZE(finalizer_policy, (threshold)(finalizers));
    };

/**
 * Submits a finalizer policy change to Instant Finality
 *
 * @param finalizer_policy - finalizer policy to be set
 */
    inline void set_finalizers( const finalizer_policy& finalizer_policy ) {
        for (const auto& finalizer : finalizer_policy.finalizers)
            eosio::check(finalizer.public_key.size() == sizeof(bls_g1), "public key has a wrong size" );
        auto packed = eosio::pack(finalizer_policy);
        internal_use_do_not_use::set_finalizers(0, packed.data(), packed.size());
    }

/**
 * Submits an ML-DSA-87 finalizer policy change to Instant Finality.
 * Requires the MLDSA87_FINALITY protocol feature.
 *
 * @param finalizer_policy - finalizer policy containing raw 2592-byte public keys
 */
    inline void set_finalizers_mldsa87( const finalizer_policy& finalizer_policy ) {
        for (const auto& finalizer : finalizer_policy.finalizers)
            eosio::check(finalizer.public_key.size() == 2592, "public key has a wrong size" );
        auto packed = eosio::pack(finalizer_policy);
        internal_use_do_not_use::set_finalizers(1, packed.data(), packed.size());
    }

/**
 * Submits a Falcon-1024 finalizer policy change to Instant Finality.
 * Requires the FALCON1024_FINALITY protocol feature.
 *
 * @param finalizer_policy - finalizer policy containing raw 1793-byte public keys
 */
    inline void set_finalizers_falcon1024( const finalizer_policy& finalizer_policy ) {
        for (const auto& finalizer : finalizer_policy.finalizers)
            eosio::check(finalizer.public_key.size() == 1793, "public key has a wrong size" );
        auto packed = eosio::pack(finalizer_policy);
        internal_use_do_not_use::set_finalizers(2, packed.data(), packed.size());
    }

/**
 * Verifies an ML-DSA-87 finalizer proof of possession for this chain and account.
 * The host binds the proof to its chain ID, the account and the raw public key.
 * Requires the MLDSA87_FINALITY protocol feature.
 *
 * @param account - account registering the key
 * @param public_key - raw 2592-byte ML-DSA-87 public key
 * @param proof - raw 4627-byte ML-DSA-87 proof of possession
 * @return true if the proof is valid
 */
    inline bool verify_mldsa87_finalizer_key( uint64_t account, const std::vector<char>& public_key,
                                             const std::vector<char>& proof ) {
        return internal_use_do_not_use::verify_mldsa87_finalizer_key(
            account, public_key.data(), public_key.size(), proof.data(), proof.size()) == 1;
    }

/**
 * Verifies a Falcon-1024 finalizer proof of possession for this chain and account.
 * The host binds the proof to its chain ID, the account and the raw public key.
 * Requires the FALCON1024_FINALITY protocol feature.
 *
 * @param account - account registering the key
 * @param public_key - raw 1793-byte Falcon-1024 public key
 * @param proof - padded 1280-byte Falcon-1024 proof of possession
 * @return true if the proof is valid
 */
    inline bool verify_falcon1024_finalizer_key( uint64_t account, const std::vector<char>& public_key,
                                                const std::vector<char>& proof ) {
        return internal_use_do_not_use::verify_falcon1024_finalizer_key(
            account, public_key.data(), public_key.size(), proof.data(), proof.size()) == 1;
    }

} //eosio
