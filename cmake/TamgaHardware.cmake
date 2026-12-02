# Hardware fingerprint detection (tamga_hw_fingerprint_detect).
#
# TAMGA_HARDWARE_FINGERPRINT=ON (the default) compiles the platform reader for
# the host OS: Windows pulls in iphlpapi and advapi32, macOS the IOKit and
# CoreFoundation frameworks. All of them are OS components, so the library
# still has no package dependency. Turning it OFF drops those links entirely;
# the API stays in the ABI and every source then reports not-on-this-platform.
#
# The Linux reader is plain file reads and is compiled everywhere that has
# POSIX, because its tests drive it through a fake directory tree.

option(TAMGA_HARDWARE_FINGERPRINT
       "Compile the platform readers behind tamga_hw_fingerprint_detect()" ON)

# Captured while this module is included, which happens from the top level:
# CMAKE_CURRENT_SOURCE_DIR inside a function would be the CALLER's directory.
# Defined here rather than borrowed from another module, so the include order
# of the two cannot matter.
set(TAMGA_HW_ROOT "${CMAKE_CURRENT_SOURCE_DIR}" CACHE INTERNAL "tamga source root, for the hardware readers")

# The macOS reader is IOKit, which iOS, tvOS and watchOS do not have in this form:
# APPLE is true for all of them, so the desktop is named explicitly. The other
# Apple platforms get no reader and report not-on-this-platform.
if(APPLE AND NOT CMAKE_SYSTEM_NAME MATCHES "iOS|tvOS|watchOS|visionOS|xrOS")
    set(TAMGA_HW_MACOS TRUE CACHE INTERNAL "build for macOS")
else()
    set(TAMGA_HW_MACOS FALSE CACHE INTERNAL "build for macOS")
endif()

# Adds the definition and the OS libraries to one target that contains the
# library's sources (the library itself, and the tests that compile them).
#
# hw_linux.c needs _XOPEN_SOURCE=700 under glibc's strict -std=c11: realpath is
# an X/Open function that _POSIX_C_SOURCE alone does not declare. The macro is
# given to that one file from here -- per target directory, because a source
# file property is otherwise visible only in the directory that set it, and the
# whitebox tests and the fuzz library compile this file from their own
# directories -- instead of being #defined in the source, where its reserved
# spelling is a clang-tidy finding. Every target that compiles hw_linux.c must
# call this function.
function(tamga_configure_hardware TARGET)
    set_source_files_properties(${TAMGA_HW_ROOT}/src/util/hw_linux.c
        TARGET_DIRECTORY ${TARGET}
        PROPERTIES COMPILE_DEFINITIONS _XOPEN_SOURCE=700)
    if(TAMGA_HARDWARE_FINGERPRINT)
        target_compile_definitions(${TARGET} PRIVATE TAMGA_HW_ENABLED=1)
        if(WIN32)
            target_link_libraries(${TARGET} PRIVATE iphlpapi advapi32)
        elseif(TAMGA_HW_MACOS)
            target_link_libraries(${TARGET} PRIVATE "-framework IOKit" "-framework CoreFoundation")
        endif()
    else()
        target_compile_definitions(${TARGET} PRIVATE TAMGA_HW_ENABLED=0)
    endif()
endfunction()
