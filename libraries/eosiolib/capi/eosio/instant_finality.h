#pragma once
#include "types.h"
#ifdef __cplusplus
extern "C" {
#endif

/**
 * @defgroup instant_finality_c Instant_finality C API
 * @ingroup c_api
 * @brief Defines %C Instant_finality API
 */

/**
 * Submits a finalizer policy change to Instant Finality
 *
 * @param packed_finalizer_format - 0 for BLS, 1 for ML-DSA-87 (requires MLDSA87_FINALITY),
 *                                 2 for Falcon-1024 (requires FALCON1024_FINALITY),
 *                                 3 for ML-DSA-65 (requires MLDSA65_FINALITY),
 *                                 4 for Falcon-512 (requires FALCON512_FINALITY)
 * @param data - pointer finalizer_policy object packed as bytes
 * @param len  - size of packed finalizer_policy object
 * @pre `data` is a valid pointer to a range of memory at least `len` bytes long that contains packed abi_finalizer_policy data
 * abi_finalizer_policy structure is defined in instant_finality.hpp
 */
__attribute__((eosio_wasm_import))
void set_finalizers( uint64_t packed_finalizer_format, const char* data, uint32_t len );

/**
 * Verifies an ML-DSA-87 finalizer proof bound to the host chain ID, account and public key.
 * Requires the MLDSA87_FINALITY protocol feature.
 *
 * @param account - account registering the key
 * @param public_key - raw ML-DSA-87 public key
 * @param public_key_len - public key size, exactly 2592 bytes
 * @param proof - raw ML-DSA-87 proof of possession
 * @param proof_len - proof size, exactly 4627 bytes
 * @return 1 for a valid proof, 0 for an invalid proof or encoding
 */
__attribute__((eosio_wasm_import))
int32_t verify_mldsa87_finalizer_key( uint64_t account, const char* public_key, uint32_t public_key_len,
                                    const char* proof, uint32_t proof_len );

/**
 * Verifies a Falcon-1024 finalizer proof bound to the host chain ID, account and public key.
 * Requires the FALCON1024_FINALITY protocol feature.
 *
 * @param account - account registering the key
 * @param public_key - raw Falcon-1024 public key
 * @param public_key_len - public key size, exactly 1793 bytes
 * @param proof - padded Falcon-1024 proof of possession
 * @param proof_len - proof size, exactly 1280 bytes
 * @return 1 for a valid proof, 0 for an invalid proof or encoding
 */
__attribute__((eosio_wasm_import))
int32_t verify_falcon1024_finalizer_key( uint64_t account, const char* public_key, uint32_t public_key_len,
                                        const char* proof, uint32_t proof_len );

/**
 * Verifies an ML-DSA-65 finalizer proof bound to the host chain ID, account and public key.
 * Requires the MLDSA65_FINALITY protocol feature.
 *
 * @param account - account registering the key
 * @param public_key - raw ML-DSA-65 public key
 * @param public_key_len - public key size, exactly 1952 bytes
 * @param proof - raw ML-DSA-65 proof of possession
 * @param proof_len - proof size, exactly 3309 bytes
 * @return 1 for a valid proof, 0 for an invalid proof or encoding
 */
__attribute__((eosio_wasm_import))
int32_t verify_mldsa65_finalizer_key( uint64_t account, const char* public_key, uint32_t public_key_len,
                                    const char* proof, uint32_t proof_len );

/**
 * Verifies a Falcon-512 finalizer proof bound to the host chain ID, account and public key.
 * Requires the FALCON512_FINALITY protocol feature.
 *
 * @param account - account registering the key
 * @param public_key - raw Falcon-512 public key
 * @param public_key_len - public key size, exactly 897 bytes
 * @param proof - padded Falcon-512 proof of possession
 * @param proof_len - proof size, exactly 666 bytes
 * @return 1 for a valid proof, 0 for an invalid proof or encoding
 */
__attribute__((eosio_wasm_import))
int32_t verify_falcon512_finalizer_key( uint64_t account, const char* public_key, uint32_t public_key_len,
                                        const char* proof, uint32_t proof_len );

#ifdef __cplusplus
}
#endif
