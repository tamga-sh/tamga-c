# The offline-activation file backend (src/offline/file_backend_posix.c) uses
# POSIX 2008 calls -- O_NOFOLLOW, O_CLOEXEC, fsync, lstat -- that glibc hides
# under a strict -std=c11 unless a feature-test macro asks for them. The macro is
# given to that one file from here, per target directory (a source file property
# is otherwise visible only in the directory that set it, and the allocation-
# failure test and the fuzz library compile this file from their own
# directories), instead of being #defined in the source, where its reserved
# spelling is a clang-tidy finding. Every target that compiles the library's
# sources itself must call tamga_configure_offline().
set(TAMGA_OFFLINE_ROOT "${CMAKE_CURRENT_SOURCE_DIR}" CACHE INTERNAL "tamga source root, for the offline backend")

function(tamga_configure_offline TARGET)
    if(NOT WIN32)
        set_source_files_properties(${TAMGA_OFFLINE_ROOT}/src/offline/file_backend_posix.c
            TARGET_DIRECTORY ${TARGET}
            PROPERTIES COMPILE_DEFINITIONS _POSIX_C_SOURCE=200809L)
    endif()
endfunction()
