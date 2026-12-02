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

# Adds the definition and the OS libraries to one target that contains the
# library's sources (the library itself, and the tests that compile them).
function(tamga_configure_hardware TARGET)
    if(TAMGA_HARDWARE_FINGERPRINT)
        target_compile_definitions(${TARGET} PRIVATE TAMGA_HW_ENABLED=1)
        if(WIN32)
            target_link_libraries(${TARGET} PRIVATE iphlpapi advapi32 ws2_32)
        elseif(APPLE)
            target_link_libraries(${TARGET} PRIVATE "-framework IOKit" "-framework CoreFoundation")
        endif()
    else()
        target_compile_definitions(${TARGET} PRIVATE TAMGA_HW_ENABLED=0)
    endif()
endfunction()
