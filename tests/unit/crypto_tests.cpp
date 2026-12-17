/**
 *  @file
 *  @copyright defined in eosio.cdt/LICENSE.txt
 */

#include <eosio/tester.hpp>
#include <eosio/crypto.hpp>
#include <eosio/datastream.hpp>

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

EOSIO_TEST_BEGIN(mldsa87_encoding_test)
   eosio::mldsa87_public_key raw_key{};
   raw_key.front() = 1;
   raw_key.back() = 2;
   public_key key(std::in_place_index<3>, raw_key);
   auto packed_key = eosio::pack(key);
   CHECK_EQUAL( packed_key.size(), 2593 )
   CHECK_EQUAL( packed_key.front(), 3 )
   CHECK_EQUAL( packed_key[1], 1 )
   CHECK_EQUAL( packed_key.back(), 2 )
   CHECK_EQUAL( eosio::unpack<public_key>(packed_key) == key, true )

   eosio::mldsa87_signature raw_signature{};
   raw_signature.front() = 4;
   raw_signature[2592] = 5;
   raw_signature.back() = 6;
   signature sig(std::in_place_index<3>, raw_signature);
   auto packed_signature = eosio::pack(sig);
   CHECK_EQUAL( packed_signature.size(), 7220 )
   CHECK_EQUAL( packed_signature.front(), 3 )
   CHECK_EQUAL( packed_signature[1], 4 )
   CHECK_EQUAL( packed_signature[2593], 5 )
   CHECK_EQUAL( packed_signature.back(), 6 )
   CHECK_EQUAL( eosio::unpack<signature>(packed_signature) == sig, true )

   CHECK_EQUAL( eosio::pack(public_key(std::in_place_index<0>, eosio::ecc_public_key{})).size(), 34 )
   CHECK_EQUAL( eosio::pack(signature(std::in_place_index<1>, eosio::ecc_signature{})).size(), 66 )
EOSIO_TEST_END

EOSIO_TEST_BEGIN(falcon1024_encoding_test)
   eosio::falcon1024_public_key raw_key{};
   raw_key.front() = 10;
   raw_key.back() = 2;
   public_key key(std::in_place_index<4>, raw_key);
   auto packed_key = eosio::pack(key);
   CHECK_EQUAL( packed_key.size(), 1794 )
   CHECK_EQUAL( packed_key.front(), 4 )
   CHECK_EQUAL( packed_key[1], 10 )
   CHECK_EQUAL( packed_key.back(), 2 )
   CHECK_EQUAL( eosio::unpack<public_key>(packed_key) == key, true )

   eosio::falcon1024_signature raw_signature{};
   raw_signature.front() = 10;
   raw_signature[1792] = 2;
   raw_signature[1793] = 58;
   raw_signature.back() = 6;
   signature sig(std::in_place_index<4>, raw_signature);
   auto packed_signature = eosio::pack(sig);
   CHECK_EQUAL( packed_signature.size(), 3074 )
   CHECK_EQUAL( packed_signature.front(), 4 )
   CHECK_EQUAL( packed_signature[1], 10 )
   CHECK_EQUAL( packed_signature[1793], 2 )
   CHECK_EQUAL( packed_signature[1794], 58 )
   CHECK_EQUAL( packed_signature.back(), 6 )
   CHECK_EQUAL( eosio::unpack<signature>(packed_signature) == sig, true )

   packed_key.pop_back();
   packed_signature.pop_back();
   CHECK_ASSERT( "datastream attempted to read past the end", [&]() { eosio::unpack<public_key>(packed_key); } )
   CHECK_ASSERT( "datastream attempted to read past the end", [&]() { eosio::unpack<signature>(packed_signature); } )
EOSIO_TEST_END

template<size_t I>
void check_pq_recovery() {
   const eosio::checksum256 digest{};
   const public_key key(std::in_place_index<I>);
   const signature sig(std::in_place_index<I>);
   auto packed_key = eosio::pack(key);
   const auto packed_sig = eosio::pack(sig);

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
EOSIO_TEST_END

int main(int argc, char* argv[]) {
   bool verbose = false;
   if( argc >= 2 && std::strcmp( argv[1], "-v" ) == 0 ) {
      verbose = true;
   }
   silence_output(!verbose);

   EOSIO_TEST(public_key_type_test)
   EOSIO_TEST(signature_type_test)
   EOSIO_TEST(mldsa87_encoding_test)
   EOSIO_TEST(falcon1024_encoding_test)
   EOSIO_TEST(pq_recovery_test)
   return has_failed();
}
