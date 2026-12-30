# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT

cmake_minimum_required(VERSION 3.16)

# The version is VERSION's, so the library, the package and the release tag agree.
file(READ "${CMAKE_CURRENT_SOURCE_DIR}/VERSION" IYA_GNAP_VERSION)
string(STRIP "${IYA_GNAP_VERSION}" IYA_GNAP_VERSION)
project(iya_gnap VERSION ${IYA_GNAP_VERSION} LANGUAGES C CXX)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# On when this is the top-level project (a checkout, the Docker test stage); a package
# build (a Conan recipe, add_subdirectory) turns them off and gets the library alone.
if(CMAKE_SOURCE_DIR STREQUAL PROJECT_SOURCE_DIR)
  set(IYA_GNAP_TOP_LEVEL ON)
else()
  set(IYA_GNAP_TOP_LEVEL OFF)
endif()
option(IYA_GNAP_BUILD_TESTS "Build the tests" ${IYA_GNAP_TOP_LEVEL})
option(IYA_GNAP_BUILD_PROGRAMS "Build the demo and the command-line programs" ${IYA_GNAP_TOP_LEVEL})
# The embedded iya-sts PEP (iya-sts#1206), as the Rust library's optional `pep`
# feature. OFF builds the library without iya-pep-c: the C++ PEP API is left
# out, the C decide functions answer "unavailable" (403), and a configuration
# with a `pep` section is refused at load.
option(IYA_GNAP_PEP "Build the embedded iya-sts PEP (fetches iya-pep-c at a pinned commit)" ON)

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

# 3.5: ML-DSA, SLH-DSA and the message signature API (src/sigalg.cpp).
find_package(OpenSSL 3.5 REQUIRED)
find_package(Threads REQUIRED)
# libjwt, the standard JOSE library (src/crypto_table.cpp says which algorithm
# it carries), found through pkg-config; scripts/build-crypto-deps.sh builds it
# where the system has no libjwt 3.8.0 or later.
find_package(PkgConfig REQUIRED)
pkg_check_modules(IYA_LIBJWT REQUIRED IMPORTED_TARGET libjwt>=3.8.0)

# The embedded PEP is iya-pep-c at this commit, never a branch. A fetch that
# fails is left failed.
if(IYA_GNAP_PEP)
  include(FetchContent)
  FetchContent_Declare(iya_pep
    GIT_REPOSITORY https://github.com/rcbj/iya-pep-c.git
    GIT_TAG 31cf567c38acb220a7768c2dda0df8b81fb196f7)
  set(IYA_PEP_BUILD_TESTS OFF CACHE BOOL "" FORCE)
  FetchContent_MakeAvailable(iya_pep)
  set(IYA_GNAP_HAS_PEP 1)
else()
  set(IYA_GNAP_HAS_PEP 0)
endif()
# iya/gnap_features.h tells the public headers (and a consumer) which build this is.
configure_file(cmake/gnap_features.h.in ${CMAKE_CURRENT_BINARY_DIR}/generated/include/iya/gnap_features.h @ONLY)

# Static or shared as BUILD_SHARED_LIBS says (static when it is unset).
add_library(iya_gnap
  src/json.cpp
  src/url.cpp
  src/codec.cpp
  src/crypto.cpp
  src/sigalg.cpp
  src/crypto_table.cpp
  src/jose_std.cpp
  src/signer.cpp
  src/http.cpp
  src/config.cpp
  src/subject.cpp
  src/client.cpp
  src/token_cache.cpp
  src/token_safety.cpp
  src/receiver.cpp
  src/pep.cpp
  src/c_api.cpp)
add_library(iya::gnap ALIAS iya_gnap)
target_include_directories(iya_gnap
  PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
         $<BUILD_INTERFACE:${CMAKE_CURRENT_BINARY_DIR}/generated/include>
         $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
  PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(iya_gnap PUBLIC OpenSSL::SSL OpenSSL::Crypto Threads::Threads
  PRIVATE PkgConfig::IYA_LIBJWT)
if(IYA_GNAP_PEP)
  # INSTALL_INTERFACE names the imported target. iya_pep stays in its own export set,
  # which find_dependency(iya_pep) loads before this package's targets.
  target_link_libraries(iya_gnap PUBLIC $<BUILD_INTERFACE:iya::pep> $<INSTALL_INTERFACE:iya::pep>)
endif()
# The C++ headers need C++17; a consumer gets that from the target.
target_compile_features(iya_gnap PUBLIC cxx_std_17)
set_target_properties(iya_gnap PROPERTIES
  EXPORT_NAME gnap
  POSITION_INDEPENDENT_CODE ON
  INSTALL_RPATH "$ORIGIN"
  VERSION ${PROJECT_VERSION}
  # 0.x: every minor version may break the ABI.
  SOVERSION ${PROJECT_VERSION_MAJOR}.${PROJECT_VERSION_MINOR})

# The library, its public headers (include/ holds nothing else), and a CMake package:
#   find_package(iya_gnap REQUIRED)
#   target_link_libraries(app PRIVATE iya::gnap)
install(TARGETS iya_gnap EXPORT iya_gnapTargets
  ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
  LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
  RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
  INCLUDES DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(DIRECTORY include/ DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(FILES ${CMAKE_CURRENT_BINARY_DIR}/generated/include/iya/gnap_features.h
  DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/iya)
install(EXPORT iya_gnapTargets NAMESPACE iya:: DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/iya_gnap)
configure_package_config_file(cmake/iya_gnapConfig.cmake.in
  ${CMAKE_CURRENT_BINARY_DIR}/iya_gnapConfig.cmake
  INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/iya_gnap)
write_basic_package_version_file(${CMAKE_CURRENT_BINARY_DIR}/iya_gnapConfigVersion.cmake
  COMPATIBILITY SameMinorVersion)
install(FILES
  ${CMAKE_CURRENT_BINARY_DIR}/iya_gnapConfig.cmake
  ${CMAKE_CURRENT_BINARY_DIR}/iya_gnapConfigVersion.cmake
  DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/iya_gnap)

if(IYA_GNAP_BUILD_PROGRAMS OR IYA_GNAP_BUILD_TESTS)
add_executable(gnap-demo src/demo_main.cpp)
target_include_directories(gnap-demo PRIVATE src include)
target_link_libraries(gnap-demo PRIVATE iya_gnap)
endif()

if(IYA_GNAP_BUILD_TESTS)
add_executable(gnap_c_tests tests/c_tests.c tests/harness.cpp)
target_include_directories(gnap_c_tests PRIVATE tests src include)
target_link_libraries(gnap_c_tests PRIVATE iya_gnap)
set_target_properties(gnap_c_tests PROPERTIES LINKER_LANGUAGE CXX)
add_executable(gnap_trust_tests tests/trust.cpp)
target_include_directories(gnap_trust_tests PRIVATE src include)
target_link_libraries(gnap_trust_tests PRIVATE iya_gnap OpenSSL::SSL OpenSSL::Crypto Threads::Threads)
add_executable(gnap_cpp_smoke tests/cpp_smoke.cpp)
target_link_libraries(gnap_cpp_smoke PRIVATE iya_gnap)
enable_testing()
set(IYA_GNAP_CTESTS
  TestDefaultsAccessAndFillsTransmitter
  TestDropsSSFRightsAndTransmitterWhenSignalsIsFalse
  TestRefusesSignalsOffWhenSSFRightsWereTheOnlyOnes
  TestRefusesASignalsValueThatIsNotTrueOrFalse
  TestInteractionHashVector
  TestRefusesFrontChannelForeignAndAHashThatIsNotOurs
  TestFinishesARedirectChecksTheIDTokenAndRotates
  TestProvesTheKeyWithDetachedJWSAndMutualTLS
  TestRefusesBearerBadAudienceAndASubjectThatDoesNotMatch
  TestAcceptsTheApplicationIdentifierAsTheIDTokenAudience
  TestCertificateChainPutsTheLeafInTheKeyAndTheChainOnTLS
  TestUIDFromAccountKeepsTheProtocolSubject
  TestPercentDecodesTheUserPartAndKeepsInvalidEncoding
  TestUIDStaysUnsetWithoutAnAccountIdentifier
  TestVerifiesASETAndRefusesAnotherKey
  TestReadsSubjectForms
  TestPollsWithTheGNAPTokenAndAcknowledges
  TestCDecideWithoutAPepIsUnavailableAnd403
  TestA401GoesToOnUnauthorizedAndThePollSucceedsWithANewGrant
  TestWithoutOnUnauthorizedA401IsAFailedPoll
  TestCDecideGrantDeniesAnEndedGrantWithoutAsking
  TestCPepStatusIsEmptyWithoutAPepSection
  TestCReceiverOptionsDefaultsAndCreate
  TestCDecisionFreeIsSafeTwice)
foreach(name ${IYA_GNAP_CTESTS})
  add_test(NAME ${name} COMMAND gnap_c_tests ${name})
endforeach()
# tlsCa, the host name, the forged leaf, the mtls client certificate, and trust_chain.py.
set(IYA_GNAP_TRUST_TESTS
  TestTlsCaChainIsTheTrustStore
  TestAForgedLeafBeforeTheRealCaIsRefused
  TestHostNameIsChecked
  TestHostNameIsCheckedWithoutTlsCa
  TestClientPresentsItsSelfSignedCertWhenTheCaListNamesAnother
  TestConfigureWritesTheWholeChain)
foreach(name ${IYA_GNAP_TRUST_TESTS})
  add_test(NAME ${name} COMMAND gnap_trust_tests ${name})
  set_tests_properties(${name} PROPERTIES WORKING_DIRECTORY ${CMAKE_SOURCE_DIR} TIMEOUT 180)
endforeach()
add_test(NAME CppSmoke COMMAND gnap_cpp_smoke)
# scripts/test_admin_transactions.py: the install script's Iya-Transaction-ID on a marked /admin-api
# call, a fresh one per call, and the fallback without it, against a stubbed HTTP layer (#59).
add_test(NAME InstallScriptTransactionIds COMMAND python3 -I ${CMAKE_CURRENT_SOURCE_DIR}/scripts/test_admin_transactions.py)
# The signature interop vectors (tests/vectors, made by iya-sts's signer) through verify_compact_jws.
# What the client signs: every key proof with every algorithm (tests/outbound.cpp);
# OUTBOUND_ARTIFACTS=<dir> also writes them for the sig-interop-vectors outbound harness.
add_executable(gnap_outbound tests/outbound.cpp)
target_include_directories(gnap_outbound PRIVATE tests src include)
target_compile_definitions(gnap_outbound PRIVATE OUTBOUND_VECTORS_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors/outbound")
target_link_libraries(gnap_outbound PRIVATE iya_gnap OpenSSL::Crypto)
foreach(name
    TestEveryAlgorithmSignsHttpsig
    TestEveryAlgorithmSignsJwsd
    TestEveryAlgorithmSignsJws
    TestKeyRules
    TestConfigReadsKeyAlgorithmAndJws)
  add_test(NAME ${name} COMMAND gnap_outbound ${name})
endforeach()

# The algorithm table (src/crypto_table.cpp): a row for every algorithm, what
# each Iya row waits for, both providers at once from a barrier, and strict
# base64url.
add_executable(crypto_table_tests tests/crypto_table.cpp)
target_include_directories(crypto_table_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src ${CMAKE_CURRENT_SOURCE_DIR}/tests ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_compile_definitions(crypto_table_tests PRIVATE SIG_VECTORS_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors"
  OUTBOUND_VECTORS_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors/outbound")
target_link_libraries(crypto_table_tests PRIVATE iya_gnap OpenSSL::Crypto Threads::Threads)
foreach(name TestEveryAlgorithmHasOneRow TestEveryIyaRowNamesWhatItWaitsFor TestStandardAndIyaRowsRunInParallel
        TestNonCanonicalBase64urlIsRefused TestPssSaltIsHashLength TestDuplicateMemberNameIsRefused)
  add_test(NAME ${name} COMMAND crypto_table_tests ${name})
  set_tests_properties(${name} PROPERTIES TIMEOUT 300)
endforeach()
add_executable(gnap_sig_vectors tests/sig_vectors.cpp)
target_include_directories(gnap_sig_vectors PRIVATE tests src include)
target_compile_definitions(gnap_sig_vectors PRIVATE SIG_VECTORS_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors")
target_link_libraries(gnap_sig_vectors PRIVATE iya_gnap OpenSSL::Crypto)
set(IYA_GNAP_SIG_VECTOR_TESTS
  TestEveryValidJwsVectorVerifies
  TestEveryInvalidJwsVectorIsRefused
  TestHmacVectorsAreRefusedAsSecurityEventTokens
  TestTheAlgorithmNamedEd25519Verifies
  TestEveryListedAlgorithmHasAPassingVector
  TestEdDSACurveComesFromTheKey
  TestAnAkpKeyMustNameItsAlgorithm)
foreach(name ${IYA_GNAP_SIG_VECTOR_TESTS})
  add_test(NAME ${name} COMMAND gnap_sig_vectors ${name})
endforeach()
# The concurrency suite: threads released together at a barrier, many rounds each.
add_executable(gnap_concurrency_tests tests/concurrency.cpp tests/harness.cpp)
target_include_directories(gnap_concurrency_tests PRIVATE tests src include)
target_link_libraries(gnap_concurrency_tests PRIVATE iya_gnap Threads::Threads)
set(IYA_GNAP_CONCURRENCY_TESTS
  concurrency_one_finish_one_grant
  concurrency_many_users_sign_in
  subject_unverified_email_is_not_taken
  concurrency_rotate_single_flight
  concurrency_track_untrack_same_person
  concurrency_receiver_shared_state
  concurrency_session_revoked_ends_only_that_person
  concurrency_poll_versus_stop
  concurrency_account_event_ends_every_session)
foreach(name ${IYA_GNAP_CONCURRENCY_TESTS})
  add_test(NAME ${name} COMMAND gnap_concurrency_tests ${name})
  set_tests_properties(${name} PROPERTIES TIMEOUT 180)
endforeach()
# The demo, started as its own process against the stubs, with several cookie jars.
# The client's cache of grants in progress (tests/token_cache.cpp, docs/token-cache.md).
add_executable(gnap_token_cache_tests tests/token_cache.cpp tests/harness.cpp)
target_include_directories(gnap_token_cache_tests PRIVATE tests src include)
target_link_libraries(gnap_token_cache_tests PRIVATE iya_gnap Threads::Threads)
foreach(name tc_envelope tc_pending_id_is_random
  tc_push_finish_sealed tc_revoked_is_remembered tc_redaction tc_hardening
        tc_concurrency_sealed_pending)
  add_test(NAME ${name} COMMAND gnap_token_cache_tests ${name})
  set_tests_properties(${name} PROPERTIES TIMEOUT 120)
endforeach()
add_test(NAME concurrency_demo_many_browsers COMMAND gnap_concurrency_tests concurrency_demo_many_browsers $<TARGET_FILE:gnap-demo>)
set_tests_properties(concurrency_demo_many_browsers PROPERTIES TIMEOUT 180)
if(IYA_GNAP_PEP)
add_executable(gnap_pep_tests tests/pep.cpp tests/harness.cpp)
target_include_directories(gnap_pep_tests PRIVATE tests src include)
target_link_libraries(gnap_pep_tests PRIVATE iya_gnap)
set(IYA_GNAP_PEP_TESTS
  TestThePDPURLIsTheGrantEndpointsRealm
  TestSubjectIDPrefersAccountThenUsernameThenPreferredThenSub
  TestAddSubjectsDefaultsOnAndOnlyABoolean
  TestTheAssertionKeyMustNotBeTheClientKey
  TestDecideGrantDeniesAnEndedGrantWithoutAsking
  TestLocalModeFailsClosedThenDecidesInProcess
  TestTheReceiverAsksForThePolicyEventAndNamesTheApplication
  TestAReusedStreamGetsThePolicyEventAdded
  TestThePEPsStreamStateFollowsThePolls
  TestCentralWithoutACacheDoesNotAskForThePolicyEvent
  TestTheCAPIDecidesWithFullAccessAndCarriesObligationsAndAdvice)
foreach(name ${IYA_GNAP_PEP_TESTS})
  add_test(NAME ${name} COMMAND gnap_pep_tests ${name})
  set_tests_properties(${name} PROPERTIES TIMEOUT 180)
endforeach()
add_executable(gnap_demo_flow_tests tests/demo_flow.cpp src/demo_main.cpp)
target_include_directories(gnap_demo_flow_tests PRIVATE tests src include)
target_compile_definitions(gnap_demo_flow_tests PRIVATE IYA_GNAP_DEMO_NO_MAIN IYA_GNAP_DEMO_FLOW)
target_link_libraries(gnap_demo_flow_tests PRIVATE iya_gnap Threads::Threads OpenSSL::Crypto)
add_test(NAME demo_flow_matches_the_policy COMMAND gnap_demo_flow_tests)
set_tests_properties(demo_flow_matches_the_policy PROPERTIES TIMEOUT 180)
else()
# Without the PEP, a pep section is refused at load, naming the option.
add_test(NAME TestAPepSectionIsRefusedWithoutThePep COMMAND gnap_c_tests TestAPepSectionIsRefusedWithoutThePep)
endif()
endif()
