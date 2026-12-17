/**
 *  @file
 *  @copyright defined in eosio.cdt/LICENSE.txt
 */

#include <eosio/tester.hpp>
#include <eosio/crypto.hpp>
#include <eosio/datastream.hpp>
#include <eosio/instant_finality.hpp>

#include <algorithm>

using eosio::public_key;
using eosio::signature;
using namespace eosio::native;

// Definitions in `eosio.cdt/libraries/eosio/crypto.hpp`
EOSIO_TEST_BEGIN(public_key_type_test)
   // -----------------------------------------------------
   // bool operator==(const public_key&, const public_key&)
   CHECK_EQUAL( (public_key(std::in_place_index<0>, std::array<char, 33>{})  == public_key(std::in_place_index<0>, std::array<char, 33>{})), true  )
   CHECK_EQUAL( (public_key(std::in_place_index<0>, std::array<char, 33>{1}) == public_key(std::in_place_index<0>, std::array<char, 33>{})), false )

   // -----------------------------------------------------
   // bool operator!=(const public_key&, const public_key&)
   CHECK_EQUAL( (public_key(std::in_place_index<0>, std::array<char, 33>{})  != public_key(std::in_place_index<0>, std::array<char, 33>{})), false )
   CHECK_EQUAL( (public_key(std::in_place_index<0>, std::array<char, 33>{1}) != public_key(std::in_place_index<0>, std::array<char, 33>{})), true  )
EOSIO_TEST_END

// Definitions in `eosio.cdt/libraries/eosio/crypto.hpp`
EOSIO_TEST_BEGIN(signature_type_test)
   // ---------------------------------------------------
   // bool operator==(const signature&, const signature&)
   CHECK_EQUAL( (signature(std::in_place_index<0>, std::array<char, 65>{})  == signature(std::in_place_index<0>, std::array<char, 65>{})), true  )
   CHECK_EQUAL( (signature(std::in_place_index<0>, std::array<char, 65>{1}) == signature(std::in_place_index<0>, std::array<char, 65>{})), false )

   // ---------------------------------------------------
   // bool operator!=(const signature&, const signature&)
   CHECK_EQUAL( (signature(std::in_place_index<0>, std::array<char, 65>{1}) != signature(std::in_place_index<0>, std::array<char, 65>{})), true  )
   CHECK_EQUAL( (signature(std::in_place_index<0>, std::array<char, 65>{})  != signature(std::in_place_index<0>, std::array<char, 65>{})), false )
EOSIO_TEST_END

template<size_t I, typename Key, typename Signature>
void check_pq_encoding(size_t key_size, size_t signature_size) {
   Key raw_key{};
   raw_key.front() = 1;
   raw_key.back() = 2;
   public_key key(std::in_place_index<I>, raw_key);
   auto packed_key = eosio::pack(key);
   CHECK_EQUAL( packed_key.size(), 1 + key_size )
   CHECK_EQUAL( packed_key.front(), I )
   CHECK_EQUAL( packed_key[1], 1 )
   CHECK_EQUAL( packed_key.back(), 2 )
   CHECK_EQUAL( eosio::unpack<public_key>(packed_key) == key, true )

   Signature raw_signature{};
   std::copy(raw_key.begin(), raw_key.end(), raw_signature.begin());
   raw_signature[raw_key.size()] = 5;
   raw_signature.back() = 6;
   signature sig(std::in_place_index<I>, raw_signature);
   auto packed_signature = eosio::pack(sig);
   CHECK_EQUAL( packed_signature.size(), 1 + key_size + signature_size )
   CHECK_EQUAL( std::equal(packed_key.begin(), packed_key.end(), packed_signature.begin()), true )
   CHECK_EQUAL( packed_signature[1 + key_size], 5 )
   CHECK_EQUAL( packed_signature.back(), 6 )
   CHECK_EQUAL( eosio::unpack<signature>(packed_signature) == sig, true )

   packed_key.pop_back();
   packed_signature.pop_back();
   CHECK_ASSERT( "datastream attempted to read past the end", [&]() { eosio::unpack<public_key>(packed_key); } )
   CHECK_ASSERT( "datastream attempted to read past the end", [&]() { eosio::unpack<signature>(packed_signature); } )
}

EOSIO_TEST_BEGIN(pq_encoding_test)
   static_assert( std::variant_size_v<public_key> == 11 );
   static_assert( std::variant_size_v<signature> == 7 );
   check_pq_encoding<3, eosio::mldsa87_public_key, eosio::mldsa87_signature>(2592, 4627);
   check_pq_encoding<4, eosio::falcon1024_public_key, eosio::falcon1024_signature>(1793, 1280);
   check_pq_encoding<5, eosio::mldsa65_public_key, eosio::mldsa65_signature>(1952, 3309);
   check_pq_encoding<6, eosio::falcon512_public_key, eosio::falcon512_signature>(897, 666);

   CHECK_EQUAL( eosio::pack(public_key(std::in_place_index<0>, eosio::ecc_public_key{})).size(), 34 )
   CHECK_EQUAL( eosio::pack(signature(std::in_place_index<1>, eosio::ecc_signature{})).size(), 66 )
EOSIO_TEST_END

template<size_t I>
void check_pq_key_id() {
   for ( char hash : {0, 1} ) {
      std::vector<char> packed(2 + (hash == 0 ? 32 : 64));
      packed[0] = I;
      packed[1] = hash;
      packed[2] = 3;
      packed.back() = 4;
      const auto key = eosio::unpack<public_key>(packed);
      CHECK_EQUAL( key.index(), I )
      CHECK_EQUAL( std::get<I>(key).index(), hash )
      CHECK_EQUAL( eosio::pack(key) == packed, true )

      // A permission update can carry the stored ID followed by its weight.
      const auto weighted = std::make_pair(key, uint16_t{7});
      const auto bytes = eosio::pack(weighted);
      CHECK_EQUAL( bytes.size(), packed.size() + 2 )
      CHECK_EQUAL( (eosio::unpack<std::pair<public_key, uint16_t>>(bytes) == weighted), true )

      packed.pop_back();
      CHECK_ASSERT( "datastream attempted to read past the end", [&]() { eosio::unpack<public_key>(packed); } )
      packed[1] = 2;
      CHECK_ASSERT( "invalid variant index", [&]() { eosio::unpack<public_key>(packed); } )
   }
}

EOSIO_TEST_BEGIN(pq_key_id_test)
   check_pq_key_id<7>();
   check_pq_key_id<8>();
   check_pq_key_id<9>();
   check_pq_key_id<10>();
EOSIO_TEST_END

template<size_t I>
void check_pq_recovery() {
   const eosio::checksum256 digest{};
   const public_key key(std::in_place_index<I>);
   const signature sig(std::in_place_index<I>);
   auto packed_key = eosio::pack(key);
   const auto packed_sig = eosio::pack(sig);

   int assertions = 0;
   auto original_assert = intrinsics::get_intrinsic<intrinsics::assert_recover_key>();
   intrinsics::set_intrinsic<intrinsics::assert_recover_key>(
      [&]( const capi_checksum256*, const char* data, size_t size, const char* pub, size_t len ) {
         ++assertions;
         CHECK_EQUAL( std::vector<char>(data, data + size) == packed_sig, true )
         CHECK_EQUAL( std::vector<char>(pub, pub + len) == packed_key, true )
      } );
   eosio::assert_recover_key(digest, sig, key);
   CHECK_EQUAL( assertions, 1 )
   intrinsics::set_intrinsic<intrinsics::assert_recover_key>(original_assert);

   int calls = 0;
   int result = packed_key.size();
   auto original = intrinsics::get_intrinsic<intrinsics::recover_key>();
   intrinsics::set_intrinsic<intrinsics::recover_key>(
      [&]( const capi_checksum256*, const char* data, size_t size, char* out, size_t capacity ) {
         ++calls;
         CHECK_EQUAL( std::vector<char>(data, data + size) == packed_sig, true )
         CHECK_EQUAL( capacity, packed_key.size() )
         if ( capacity >= packed_key.size() )
            std::memcpy( out, packed_key.data(), packed_key.size() );
         return result;
      } );

   CHECK_EQUAL( eosio::recover_key(digest, sig) == key, true )
   CHECK_EQUAL( calls, 1 )
   --result;
   CHECK_ASSERT( "invalid recovered public key", [&]() { eosio::recover_key(digest, sig); } )
   ++result;
   packed_key.front() = 0;
   CHECK_ASSERT( "invalid recovered public key", [&]() { eosio::recover_key(digest, sig); } )
   intrinsics::set_intrinsic<intrinsics::recover_key>(original);
}

EOSIO_TEST_BEGIN(pq_recovery_test)
   check_pq_recovery<3>();
   check_pq_recovery<4>();
   check_pq_recovery<5>();
   check_pq_recovery<6>();
EOSIO_TEST_END

template<intrinsics::intrinsic_name Verify, typename SetPolicy, typename VerifyProof>
void check_pq_finality(uint64_t format, size_t key_size, size_t proof_size, SetPolicy set, VerifyProof verify) {
   std::vector<char> key(key_size, 3);
   std::vector<char> proof(proof_size, 5);
   eosio::finalizer_policy policy{1, {{"alice", 1, key}}};
   const auto packed = eosio::pack(policy);
   int calls = 0;
   auto original_set = intrinsics::get_intrinsic<intrinsics::set_finalizers>();
   intrinsics::set_intrinsic<intrinsics::set_finalizers>(
      [&]( uint64_t version, const char* data, uint32_t size ) {
         ++calls;
         CHECK_EQUAL( version, format )
         CHECK_EQUAL( std::vector<char>(data, data + size) == packed, true )
      } );
   set(policy);
   policy.finalizers.front().public_key.pop_back();
   CHECK_ASSERT( "public key has a wrong size", [&]() { set(policy); } )
   CHECK_EQUAL( calls, 1 )
   intrinsics::set_intrinsic<intrinsics::set_finalizers>(original_set);

   auto original_verify = intrinsics::get_intrinsic<Verify>();
   intrinsics::set_intrinsic<Verify>(
      [&]( uint64_t account, const char* pub, uint32_t pub_len, const char* sig, uint32_t sig_len ) {
         CHECK_EQUAL( account, 42 )
         CHECK_EQUAL( std::vector<char>(pub, pub + pub_len) == key, true )
         CHECK_EQUAL( std::vector<char>(sig, sig + sig_len) == proof, true )
         return sig_len == proof_size ? 1 : 0;
      } );
   CHECK_EQUAL( verify(42, key, proof), true )
   proof.pop_back();
   CHECK_EQUAL( verify(42, key, proof), false )
   intrinsics::set_intrinsic<Verify>(original_verify);
}

EOSIO_TEST_BEGIN(pq_finality_test)
   check_pq_finality<intrinsics::verify_mldsa87_finalizer_key>(
      1, 2592, 4627, eosio::set_finalizers_mldsa87, eosio::verify_mldsa87_finalizer_key);
   check_pq_finality<intrinsics::verify_falcon1024_finalizer_key>(
      2, 1793, 1280, eosio::set_finalizers_falcon1024, eosio::verify_falcon1024_finalizer_key);
   check_pq_finality<intrinsics::verify_mldsa65_finalizer_key>(
      3, 1952, 3309, eosio::set_finalizers_mldsa65, eosio::verify_mldsa65_finalizer_key);
   check_pq_finality<intrinsics::verify_falcon512_finalizer_key>(
      4, 897, 666, eosio::set_finalizers_falcon512, eosio::verify_falcon512_finalizer_key);
EOSIO_TEST_END

int main(int argc, char* argv[]) {
   bool verbose = false;
   if( argc >= 2 && std::strcmp( argv[1], "-v" ) == 0 ) {
      verbose = true;
   }
   silence_output(!verbose);

   EOSIO_TEST(public_key_type_test)
   EOSIO_TEST(signature_type_test)
   EOSIO_TEST(pq_encoding_test)
   EOSIO_TEST(pq_key_id_test)
   EOSIO_TEST(pq_recovery_test)
   EOSIO_TEST(pq_finality_test)
   return has_failed();
}
