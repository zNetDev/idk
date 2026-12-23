include_guard(GLOBAL)

# Las flags de compilación deben coincidir con VncDrv.vcxproj.
# Si tocas una ruta, toca la otra.

if(NOT MSVC)
    message(STATUS "VncDrv skipped: the driver requires MSVC + WDK")
    return()
endif()

if(NOT DEFINED WDKContentRoot)
    if(DEFINED ENV{WDKContentRoot})
        set(WDKContentRoot "$ENV{WDKContentRoot}")
    else()
        message(FATAL_ERROR
            "WDKContentRoot is not set. Open the VS Developer Command Prompt "
            "or pass -DWDKContentRoot=C:/Program Files (x86)/Windows Kits/10")
    endif()
endif()

if(DEFINED WDK_VERSION)
    set(_wdk_version "${WDK_VERSION}")
elseif(DEFINED ENV{WDK_VERSION})
    set(_wdk_version "$ENV{WDK_VERSION}")
else()
    file(GLOB _wdk_versions LIST_DIRECTORIES true "${WDKContentRoot}/Lib/*")
    list(SORT _wdk_versions COMPARE NATURAL ORDER DESCENDING)
    set(_wdk_version "")
    foreach(_candidate IN LISTS _wdk_versions)
        if(EXISTS "${_candidate}/km/x64/wdm.lib")
            get_filename_component(_wdk_version "${_candidate}" NAME)
            break()
        endif()
    endforeach()
endif()

if(NOT _wdk_version)
    message(FATAL_ERROR "wdm.lib not found under '${WDKContentRoot}'. Set WDK_VERSION.")
endif()

set(_wdk_lib "${WDKContentRoot}/Lib/${_wdk_version}/km/x64")
set(_wdk_include "${WDKContentRoot}/Include/${_wdk_version}")

add_library(VncDrv MODULE vnc.c)
set_target_properties(VncDrv PROPERTIES
    PREFIX ""
    SUFFIX ".sys"
    OUTPUT_NAME "vnc"
    LINKER_LANGUAGE C)

target_include_directories(VncDrv PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/../libs/vnc-proto/include"
    "${_wdk_include}/km"
    "${_wdk_include}/shared"
    "${_wdk_include}/ucrt")

target_compile_definitions(VncDrv PRIVATE
    _AMD64_
    AMD64
    POOL_NX_OPTIN=1
    $<$<CONFIG:Debug>:DBG>)

target_compile_options(VncDrv PRIVATE
    /kernel
    /GS-
    /Zc:strictStrings-
    /W4
    /WX
    /utf-8)

target_link_directories(VncDrv PRIVATE "${_wdk_lib}")
target_link_options(VncDrv PRIVATE
    /DRIVER
    /SUBSYSTEM:NATIVE
    /ENTRY:DriverEntry
    /INTEGRITYCHECK
    /DYNAMICBASE
    /NXCOMPAT)
target_link_libraries(VncDrv PRIVATE wdm ntoskrnl wdmsec)
