find_package(OpenSSL 3.5 REQUIRED COMPONENTS Crypto)
add_serialauth_module(Crypto LIBRARIES OpenSSL::Crypto)