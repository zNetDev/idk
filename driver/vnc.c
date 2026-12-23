#include <ntifs.h>
#include <ntimage.h>
#include <wdmsec.h>

#include "vnc/proto.h"

typedef struct _VNC_PEB_LDR_DATA {
    ULONG Length;
    BOOLEAN Initialized;
    HANDLE SsHandle;
    LIST_ENTRY InLoadOrderModuleList;
} VNC_PEB_LDR_DATA, *PVNC_PEB_LDR_DATA;

typedef struct _VNC_PEB {
    BOOLEAN InheritedAddressSpace;
    BOOLEAN ReadImageFileExecOptions;
    BOOLEAN BeingDebugged;
    BOOLEAN BitField;
    HANDLE Mutant;
    PVOID ImageBaseAddress;
    PVNC_PEB_LDR_DATA Ldr;
} VNC_PEB, *PVNC_PEB;

typedef struct _VNC_LDR_DATA_TABLE_ENTRY {
    LIST_ENTRY InLoadOrderLinks;
    LIST_ENTRY InMemoryOrderLinks;
    LIST_ENTRY InInitializationOrderLinks;
    PVOID DllBase;
    PVOID EntryPoint;
    ULONG SizeOfImage;
    UNICODE_STRING FullDllName;
    UNICODE_STRING BaseDllName;
} VNC_LDR_DATA_TABLE_ENTRY, *PVNC_LDR_DATA_TABLE_ENTRY;

/*
 * Undocumented, exportado por ntoskrnl en todas las builds x64 soportadas.
 * Verificar antes de compilar:
 *   dumpbin /exports C:\Windows\System32\ntoskrnl.exe | findstr /i sessionid
 * Si no aparece, sustituir por PsGetProcessSessionIdEx (misma firma).
 */
NTKERNELAPI PVOID PsGetProcessPeb(PEPROCESS Process);
NTKERNELAPI ULONG PsGetProcessSessionId(PEPROCESS Process);
NTKERNELAPI NTSTATUS MmCopyVirtualMemory(PEPROCESS SourceProcess, PVOID SourceAddress,
                                         PEPROCESS TargetProcess, PVOID TargetAddress,
                                         SIZE_T BufferSize, KPROCESSOR_MODE PreviousMode,
                                         PSIZE_T ReturnSize);

#ifndef VNC_ALLOW_CROSS_SESSION
#define VNC_ALLOW_CROSS_SESSION 0
#endif

static const GUID VncDeviceClass = {
    0x4a5b6c7d, 0x1e2f, 0x4a3b, {0x9c, 0x1d, 0x2e, 0x3f, 0x4a, 0x5b, 0x6c, 0x7d}};

/* SY/BA acceso total; IU solo lo que exige DeviceIoControl (GENERIC_READ|GENERIC_WRITE). */
static const UNICODE_STRING VncSddl = RTL_CONSTANT_STRING(
    L"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12019f;;;IU)");

static NTSTATUS VncLookup(ULONG pid, PEPROCESS* out) {
    NTSTATUS status = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)pid, out);
    if (!NT_SUCCESS(status)) return status;

#if !VNC_ALLOW_CROSS_SESSION
    {
        const ULONG target = PsGetProcessSessionId(*out);
        const ULONG current = PsGetProcessSessionId(PsGetCurrentProcess());
        if (target != current) {
#if DBG
            DbgPrint("VncDrv: pid %lu en sesion %lu, actual %lu\n", pid, target, current);
#endif
            ObDereferenceObject(*out);
            *out = NULL;
            return STATUS_ACCESS_DENIED;
        }
    }
#endif
    return STATUS_SUCCESS;
}

static NTSTATUS VncPass(PDEVICE_OBJECT device, PIRP irp) {
    UNREFERENCED_PARAMETER(device);
    irp->IoStatus.Status = STATUS_SUCCESS;
    irp->IoStatus.Information = 0;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static NTSTATUS VncComplete(PIRP irp, NTSTATUS status, ULONG_PTR information) {
    irp->IoStatus.Status = status;
    irp->IoStatus.Information = information;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return status;
}

/* Rechaza direcciones que no son de usuario y rangos que desbordan. */
static BOOLEAN VncValidateRange(ULONG64 address, ULONG size) {
    if (address == 0 || size == 0) return FALSE;
    if (address >= (ULONG64)(ULONG_PTR)MmHighestUserAddress) return FALSE;
    if (address + size < address) return FALSE;
    return TRUE;
}

static NTSTATUS VncCopyVm(ULONG pid, ULONG64 address, PVOID local, SIZE_T size, BOOLEAN write,
                          PSIZE_T done) {
    PEPROCESS process = NULL;
    NTSTATUS status = VncLookup(pid, &process);
    if (!NT_SUCCESS(status)) return status;

    if (write) {
        status = MmCopyVirtualMemory(PsGetCurrentProcess(), local, process,
                                     (PVOID)(ULONG_PTR)address, size, KernelMode, done);
    } else {
        status = MmCopyVirtualMemory(process, (PVOID)(ULONG_PTR)address, PsGetCurrentProcess(),
                                     local, size, KernelMode, done);
    }

    ObDereferenceObject(process);
    return status;
}

static NTSTATUS VncModuleBase(ULONG pid, PCWSTR name, ULONG chars, PULONG64 out) {
    if (name == NULL || chars == 0 || chars > VNC_MAX_MODULE_CHARS || out == NULL)
        return STATUS_INVALID_PARAMETER;

    PEPROCESS process = NULL;
    NTSTATUS status = VncLookup(pid, &process);
    if (!NT_SUCCESS(status)) return status;

    KAPC_STATE apc;
    BOOLEAN attached = FALSE;
    status = STATUS_NOT_FOUND;

    __try {
        KeStackAttachProcess(process, &apc);
        attached = TRUE;

        PVNC_PEB peb = (PVNC_PEB)PsGetProcessPeb(process);
        if (peb != NULL && peb->Ldr != NULL) {
            PLIST_ENTRY head = &peb->Ldr->InLoadOrderModuleList;
            PLIST_ENTRY entry = head->Flink;
            for (ULONG guard = 0; entry != NULL && entry != head && guard < 512;
                 guard++, entry = entry->Flink) {
                PVNC_LDR_DATA_TABLE_ENTRY module = CONTAINING_RECORD(
                    entry, VNC_LDR_DATA_TABLE_ENTRY, InLoadOrderLinks);
                if (module->BaseDllName.Buffer == NULL) continue;
                if (module->BaseDllName.Length != chars * sizeof(WCHAR)) continue;

                ULONG index = 0;
                for (; index < chars; index++) {
                    if (RtlUpcaseUnicodeChar(module->BaseDllName.Buffer[index]) !=
                        RtlUpcaseUnicodeChar(name[index]))
                        break;
                }

                if (index == chars) {
                    *out = (ULONG64)(ULONG_PTR)module->DllBase;
                    status = STATUS_SUCCESS;
                    break;
                }
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        status = GetExceptionCode();
    }

    /* Fuera del __try: unstack nunca dentro del bloque protegido. */
    if (attached) KeUnstackDetachProcess(&apc);
    ObDereferenceObject(process);
    return status;
}

static NTSTATUS VncIoctl(PDEVICE_OBJECT device, PIRP irp) {
    UNREFERENCED_PARAMETER(device);

    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(irp);
    const ULONG code = stack->Parameters.DeviceIoControl.IoControlCode;
    const ULONG input_length = stack->Parameters.DeviceIoControl.InputBufferLength;
    const ULONG output_length = stack->Parameters.DeviceIoControl.OutputBufferLength;
    PVOID buffer = irp->AssociatedIrp.SystemBuffer;

    if (buffer == NULL || input_length < sizeof(VNC_REQ))
        return VncComplete(irp, STATUS_BUFFER_TOO_SMALL, 0);

    VNC_REQ request;
    RtlCopyMemory(&request, buffer, sizeof(request));

    if (request.magic != VNC_MAGIC) return VncComplete(irp, STATUS_INVALID_PARAMETER, 0);
    if (request.ver != VNC_VER) return VncComplete(irp, STATUS_REVISION_MISMATCH, 0);

    const ULONG64 payload = (ULONG64)input_length - sizeof(VNC_REQ);
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    ULONG_PTR information = 0;

    switch (code) {
    case IOCTL_VNC_READ: {
        if (request.size == 0 || request.size > VNC_MAX_XFER ||
            output_length < request.size || !VncValidateRange(request.addr, request.size)) {
            status = STATUS_INVALID_PARAMETER;
            break;
        }

        SIZE_T copied = 0;
        status = VncCopyVm(request.pid, request.addr, buffer, (SIZE_T)request.size, FALSE,
                           &copied);
        if (NT_SUCCESS(status)) information = copied;
        break;
    }
    case IOCTL_VNC_WRITE: {
        if (request.size == 0 || request.size > VNC_MAX_XFER ||
            payload < request.size || !VncValidateRange(request.addr, request.size)) {
            status = STATUS_INVALID_PARAMETER;
            break;
        }
        SIZE_T copied = 0;
        status = VncCopyVm(request.pid, request.addr, (PUCHAR)buffer + sizeof(VNC_REQ),
                           (SIZE_T)request.size, TRUE, &copied);
        if (NT_SUCCESS(status)) information = copied;
        break;
    }
    case IOCTL_VNC_GET_BASE: {
        if (request.size == 0 || request.size > VNC_MAX_XFER ||
            (request.size % sizeof(WCHAR)) != 0 || payload < request.size ||
            output_length < sizeof(ULONG64)) {
            status = STATUS_INVALID_PARAMETER;
            break;
        }
        const ULONG chars = (ULONG)(request.size / sizeof(WCHAR));
        ULONG64 base = 0;
        status = VncModuleBase(request.pid, (PCWSTR)((PUCHAR)buffer + sizeof(VNC_REQ)),
                               chars, &base);
        if (NT_SUCCESS(status)) {
            *(ULONG64*)buffer = base;
            information = sizeof(ULONG64);
        }
        break;
    }
    default:
        break;
    }

    return VncComplete(irp, status, information);
}

static VOID VncUnload(PDRIVER_OBJECT driver) {
    UNICODE_STRING symlink;
    RtlInitUnicodeString(&symlink, VNC_SYMLINK);
    IoDeleteSymbolicLink(&symlink);
    if (driver != NULL && driver->DeviceObject != NULL) {
        IoDeleteDevice(driver->DeviceObject);
    }
}

NTSTATUS DriverEntry(PDRIVER_OBJECT driver, PUNICODE_STRING registry_path) {
    UNREFERENCED_PARAMETER(registry_path);

    /* Obligatorio con POOL_NX_OPTIN=1: sin esto el opt-in queda sin efecto. */
    ExInitializeDriverRuntime(DrvRtPoolNxOptIn);

    UNICODE_STRING device_name;
    UNICODE_STRING symlink;
    RtlInitUnicodeString(&device_name, VNC_DEVICE);
    RtlInitUnicodeString(&symlink, VNC_SYMLINK);

    PDEVICE_OBJECT device = NULL;
    NTSTATUS status = IoCreateDeviceSecure(driver, 0, &device_name, FILE_DEVICE_UNKNOWN,
                                           FILE_DEVICE_SECURE_OPEN, FALSE, &VncSddl,
                                           &VncDeviceClass, &device);
    if (!NT_SUCCESS(status)) return status;

    device->Flags |= DO_BUFFERED_IO;
    device->Flags &= ~DO_DEVICE_INITIALIZING;

    status = IoCreateSymbolicLink(&symlink, &device_name);
    if (!NT_SUCCESS(status)) {
        IoDeleteDevice(device);
        return status;
    }

    for (ULONG index = 0; index <= (ULONG)IRP_MJ_MAXIMUM_FUNCTION; index++)
        driver->MajorFunction[index] = VncPass;
    driver->MajorFunction[IRP_MJ_DEVICE_CONTROL] = VncIoctl;
    driver->DriverUnload = VncUnload;
    return STATUS_SUCCESS;
}
