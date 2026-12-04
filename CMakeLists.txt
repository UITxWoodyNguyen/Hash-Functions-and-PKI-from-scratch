cmake_minimum_required(VERSION 3.16)
project(nt_hash_lab LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(MSVC)
    set(USE_MSVC ON)
elseif(MINGW)
    set(USE_MINGW ON)
endif()

if(NOT DEFINED NT_HASH_BUILD_VARIANT)
    if(MSVC)
        set(NT_HASH_BUILD_VARIANT "windows_msvc")
    elseif(MINGW)
        set(NT_HASH_BUILD_VARIANT "windows_mingw")
    elseif(WIN32)
        set(NT_HASH_BUILD_VARIANT "windows")
    elseif(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
        set(NT_HASH_BUILD_VARIANT "linux_gcc")
    elseif(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        set(NT_HASH_BUILD_VARIANT "linux_clang")
    else()
        set(NT_HASH_BUILD_VARIANT "unknown")
    endif()
endif()

set(NT_HASH_BUILD_DIR "${CMAKE_CURRENT_SOURCE_DIR}/build_${NT_HASH_BUILD_VARIANT}")
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${NT_HASH_BUILD_DIR}/bin")
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY "${NT_HASH_BUILD_DIR}/bin")
set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY "${NT_HASH_BUILD_DIR}/lib")

foreach(CONFIG_TYPE DEBUG RELEASE RELWITHDEBINFO MINSIZEREL)
    set(CMAKE_RUNTIME_OUTPUT_DIRECTORY_${CONFIG_TYPE} "${NT_HASH_BUILD_DIR}/bin")
    set(CMAKE_LIBRARY_OUTPUT_DIRECTORY_${CONFIG_TYPE} "${NT_HASH_BUILD_DIR}/bin")
    set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY_${CONFIG_TYPE} "${NT_HASH_BUILD_DIR}/lib")
endforeach()

if(NOT DEFINED OPENSSL_ROOT_DIR)
    if(USE_MINGW)
        set(OPENSSL_ROOT_DIR "D:/UIT/NT219/libs/openssl/gcc")
    elseif(USE_MSVC)
        set(OPENSSL_ROOT_DIR "D:/UIT/NT219/libs/openssl/msvc")
    endif()
endif()

if(USE_MSVC)
    set(OPENSSL_MSVC_INCLUDE "${OPENSSL_ROOT_DIR}/include")
    set(OPENSSL_MSVC_LIB "${OPENSSL_ROOT_DIR}/lib")
elseif(NOT WIN32)
    find_package(OpenSSL REQUIRED)
endif()

if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    add_compile_options(-Wall -Wextra)
endif()

if(USE_MINGW)
    set(OPENSSL_MIN_GW_INCLUDE "${OPENSSL_ROOT_DIR}/include")
    set(OPENSSL_MIN_GW_LIB "${OPENSSL_ROOT_DIR}/lib64")
endif()

add_library(nt_hash SHARED
    src/nt_hash.cpp
)

set_target_properties(nt_hash PROPERTIES CXX_VISIBILITY_PRESET hidden)
target_compile_definitions(nt_hash PRIVATE NT_HASH_BUILD)

target_include_directories(nt_hash
    PUBLIC
        "${CMAKE_CURRENT_SOURCE_DIR}/src"
)

if(USE_MINGW)
    target_compile_definitions(nt_hash PRIVATE _WIN32_WINNT=0x0501)
    target_include_directories(nt_hash PRIVATE "${OPENSSL_MIN_GW_INCLUDE}")
    target_link_libraries(nt_hash PRIVATE
        "${OPENSSL_MIN_GW_LIB}/libssl.a"
        "${OPENSSL_MIN_GW_LIB}/libcrypto.a"
        ws2_32
        crypt32
        bcrypt
        pthread
    )
elseif(NOT WIN32)
    target_link_libraries(nt_hash PRIVATE OpenSSL::Crypto)
endif()

if(USE_MSVC)
    target_include_directories(nt_hash PRIVATE "${OPENSSL_MSVC_INCLUDE}")
    target_link_libraries(nt_hash PRIVATE
        "${OPENSSL_MSVC_LIB}/libssl.lib"
        "${OPENSSL_MSVC_LIB}/libcrypto.lib"
        ws2_32
        crypt32
        bcrypt
    )
endif()

add_executable(hashcli
    src/hashcli.cpp
)

target_include_directories(hashcli
    PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/src"
)

target_link_libraries(hashcli PRIVATE nt_hash)

if(USE_MINGW)
    target_compile_definitions(hashcli PRIVATE _WIN32_WINNT=0x0501)
    target_include_directories(hashcli PRIVATE "${OPENSSL_MIN_GW_INCLUDE}")
    target_link_libraries(hashcli PRIVATE
        "${OPENSSL_MIN_GW_LIB}/libssl.a"
        "${OPENSSL_MIN_GW_LIB}/libcrypto.a"
        ws2_32
        crypt32
        bcrypt
        pthread
    )
elseif(NOT WIN32)
    target_link_libraries(hashcli PRIVATE OpenSSL::Crypto)
endif()

if(USE_MSVC)
    target_include_directories(hashcli PRIVATE "${OPENSSL_MSVC_INCLUDE}")
    target_link_libraries(hashcli PRIVATE
        "${OPENSSL_MSVC_LIB}/libssl.lib"
        "${OPENSSL_MSVC_LIB}/libcrypto.lib"
        ws2_32
        crypt32
        bcrypt
    )
endif()

if(USE_MSVC)
    foreach(OPENSSL_DLL libcrypto-4-x64.dll libssl-4-x64.dll)
        add_custom_command(TARGET nt_hash POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different
                "${OPENSSL_ROOT_DIR}/bin/${OPENSSL_DLL}"
                "$<TARGET_FILE_DIR:nt_hash>"
        )
        add_custom_command(TARGET hashcli POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different
                "${OPENSSL_ROOT_DIR}/bin/${OPENSSL_DLL}"
                "$<TARGET_FILE_DIR:hashcli>"
        )
    endforeach()
endif()
