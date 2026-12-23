#ifndef VNC_PROTO_H
#define VNC_PROTO_H

#include <stdint.h>

#define VNC_DEVICE  L"\\Device\\VncDrv"
#define VNC_SYMLINK L"\\??\\VncDrv"

#define VNC_MAX_XFER 0x1000u

#define VNC_MAGIC 0x564E4331u

#define VNC_VER 1u

#define VNC_REQ_SIZE 32

#define VNC_MAX_MODULE_CHARS 0x100u

#define VNC_FLAG_NONE 0u

typedef struct _VNC_REQ {
    uint32_t magic;
    uint32_t ver;
    uint32_t pid;
    uint32_t flags;
    uint64_t addr;
    uint64_t size;
} VNC_REQ;

#define VNC_REQ_HEADER_SIZE 32u

#if defined(__cplusplus)
static_assert(sizeof(VNC_REQ) == VNC_REQ_HEADER_SIZE,
              "VNC_REQ debe medir 32 bytes exactos");
#else
_Static_assert(sizeof(VNC_REQ) == VNC_REQ_HEADER_SIZE,
               "VNC_REQ debe medir 32 bytes exactos");
#endif

#define IOCTL_VNC_READ     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_VNC_WRITE    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_VNC_GET_BASE CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS)

/* El layout es contrato: 32 bytes exactos. Romper esto exige subir VNC_VER. */
typedef char vnc_req_size_check[(sizeof(VNC_REQ) == VNC_REQ_SIZE) ? 1 : -1];

#endif
