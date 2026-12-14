# The offline-activation file backend (src/offline/file_backend_posix.c) and the
# random source (src/util/random.c) use
# POSIX 2008 calls -- O_NOFOLLOW, O_CLOEXEC, fsync, lstat, openat -- and flock,
# which glibc and Apple's libc hide under a strict -std=c11 unless a feature-test
# macro asks for them. The macro is
# given to that one file from here, per target directory (a source file property
# is otherwise visible only in the directory that set it, and the allocation-
# failure test and the fuzz library compile this file from their own
# directories), instead of being #defined in the source, where its reserved
# spelling is a clang-tidy finding. Every target that compiles the library's
# sources itself must call tamga_configure_offline().
set(TAMGA_OFFLINE_ROOT "${CMAKE_CURRENT_SOURCE_DIR}" CACHE INTERNAL "tamga source root, for the offline backend")

function(tamga_configure_offline TARGET)
    if(WIN32)
        return()
    endif()
    if(APPLE)
        # flock and O_NOFOLLOW sit behind the Darwin extensions.
        set(TAMGA_OFFLINE_DEFINITIONS _DARWIN_C_SOURCE=1)
    elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        # _XOPEN_SOURCE alone would switch off glibc's default set, which is
        # where flock lives.
        set(TAMGA_OFFLINE_DEFINITIONS _XOPEN_SOURCE=700 _DEFAULT_SOURCE=1)
    else()
        # The BSDs declare all of it by default; _POSIX_C_SOURCE would hide flock.
        return()
    endif()
    # random.c needs getrandom, which sits behind the same glibc default set.
    set_source_files_properties(
        ${TAMGA_OFFLINE_ROOT}/src/offline/file_backend_posix.c
        ${TAMGA_OFFLINE_ROOT}/src/util/random.c
        TARGET_DIRECTORY ${TARGET}
        PROPERTIES COMPILE_DEFINITIONS "${TAMGA_OFFLINE_DEFINITIONS}")
endfunction()
