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

            __attribute__((eosio_wasm_import))
            int32_t verify_mldsa65_finalizer_key( uint64_t account, const char* public_key, uint32_t public_key_len,
                                                 const char* proof, uint32_t proof_len );

            __attribute__((eosio_wasm_import))
            int32_t verify_falcon512_finalizer_key( uint64_t account, const char* public_key, uint32_t public_key_len,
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

    namespace internal_use_do_not_use {
        inline void set_finalizer_policy( uint64_t format, size_t key_size, const finalizer_policy& policy ) {
            for (const auto& finalizer : policy.finalizers)
                eosio::check(finalizer.public_key.size() == key_size, "public key has a wrong size" );
            auto packed = eosio::pack(policy);
            set_finalizers(format, packed.data(), packed.size());
        }
    }

/**
 * Submits a finalizer policy change to Instant Finality
 *
 * @param finalizer_policy - finalizer policy to be set
 */
    inline void set_finalizers( const finalizer_policy& finalizer_policy ) {
        internal_use_do_not_use::set_finalizer_policy(0, sizeof(bls_g1), finalizer_policy);
    }

/**
 * Submits an ML-DSA-87 finalizer policy change to Instant Finality.
 * Requires the MLDSA87_FINALITY protocol feature.
 *
 * @param finalizer_policy - finalizer policy containing raw 2592-byte public keys
 */
    inline void set_finalizers_mldsa87( const finalizer_policy& finalizer_policy ) {
        internal_use_do_not_use::set_finalizer_policy(1, std::tuple_size_v<mldsa87_public_key>, finalizer_policy);
    }

/**
 * Submits a Falcon-1024 finalizer policy change to Instant Finality.
 * Requires the FALCON1024_FINALITY protocol feature.
 *
 * @param finalizer_policy - finalizer policy containing raw 1793-byte public keys
 */
    inline void set_finalizers_falcon1024( const finalizer_policy& finalizer_policy ) {
        internal_use_do_not_use::set_finalizer_policy(2, std::tuple_size_v<falcon1024_public_key>, finalizer_policy);
    }

/**
 * Submits an ML-DSA-65 finalizer policy change to Instant Finality.
 * Requires the MLDSA65_FINALITY protocol feature.
 *
 * @param finalizer_policy - finalizer policy containing raw 1952-byte public keys
 */
    inline void set_finalizers_mldsa65( const finalizer_policy& finalizer_policy ) {
        internal_use_do_not_use::set_finalizer_policy(3, std::tuple_size_v<mldsa65_public_key>, finalizer_policy);
    }

/**
 * Submits a Falcon-512 finalizer policy change to Instant Finality.
 * Requires the FALCON512_FINALITY protocol feature.
 *
 * @param finalizer_policy - finalizer policy containing raw 897-byte public keys
 */
    inline void set_finalizers_falcon512( const finalizer_policy& finalizer_policy ) {
        internal_use_do_not_use::set_finalizer_policy(4, std::tuple_size_v<falcon512_public_key>, finalizer_policy);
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

/**
 * Verifies an ML-DSA-65 finalizer proof of possession for this chain and account.
 * The host binds the proof to its chain ID, the account and the raw public key.
 * Requires the MLDSA65_FINALITY protocol feature.
 *
 * @param account - account registering the key
 * @param public_key - raw 1952-byte ML-DSA-65 public key
 * @param proof - raw 3309-byte ML-DSA-65 proof of possession
 * @return true if the proof is valid
 */
    inline bool verify_mldsa65_finalizer_key( uint64_t account, const std::vector<char>& public_key,
                                             const std::vector<char>& proof ) {
        return internal_use_do_not_use::verify_mldsa65_finalizer_key(
            account, public_key.data(), public_key.size(), proof.data(), proof.size()) == 1;
    }

/**
 * Verifies a Falcon-512 finalizer proof of possession for this chain and account.
 * The host binds the proof to its chain ID, the account and the raw public key.
 * Requires the FALCON512_FINALITY protocol feature.
 *
 * @param account - account registering the key
 * @param public_key - raw 897-byte Falcon-512 public key
 * @param proof - padded 666-byte Falcon-512 proof of possession
 * @return true if the proof is valid
 */
    inline bool verify_falcon512_finalizer_key( uint64_t account, const std::vector<char>& public_key,
                                                const std::vector<char>& proof ) {
        return internal_use_do_not_use::verify_falcon512_finalizer_key(
            account, public_key.data(), public_key.size(), proof.data(), proof.size()) == 1;
    }

} //eosio
