#include <ntifs.h>
#include <ntstrsafe.h>

/**
 * Windows Kernel Process Protection Driver
 *
 * Educational implementation demonstrating kernel-level process protection
 * techniques for anti-cheat and security research purposes.
 */

// Process access rights definitions
#ifndef PROCESS_VM_READ
#define PROCESS_VM_READ (0x0010)
#endif

#ifndef PROCESS_VM_WRITE
#define PROCESS_VM_WRITE (0x0020)
#endif

#ifndef PROCESS_VM_OPERATION
#define PROCESS_VM_OPERATION (0x0008)
#endif

#ifndef PROCESS_SUSPEND_RESUME
#define PROCESS_SUSPEND_RESUME (0x0800)
#endif

#ifndef PROCESS_TERMINATE
#define PROCESS_TERMINATE (0x0001)
#endif

#ifndef PROCESS_QUERY_INFORMATION
#define PROCESS_QUERY_INFORMATION 0x0400
#endif

#define SystemHandleInformation 16
#define PROTECTION_GRACE_PERIOD_100NS 20000000LL  // 2 seconds
#define SCANNER_INTERVAL_100NS -300000000LL        // 30 seconds
#define INITIAL_HANDLE_BUFFER_SIZE (1024 * 1024)

//
// Structure to track the protected process information
//
typedef struct _TRACKED_PROCESS {
    BOOLEAN         IsActive;
    HANDLE          ProcessId;
    PEPROCESS       ProcessObject;
    UNICODE_STRING  ProcessName;
    LARGE_INTEGER   StartTime;
    BOOLEAN         ProtectionEnabled;
} TRACKED_PROCESS, * PTRACKED_PROCESS;

//
// System handle information structures (undocumented)
//
typedef struct _SYSTEM_HANDLE_TABLE_ENTRY_INFO {
    USHORT UniqueProcessId;
    USHORT CreatorBackTraceIndex;
    UCHAR  ObjectTypeIndex;
    UCHAR  HandleAttributes;
    USHORT HandleValue;
    PVOID  Object;
    ULONG  GrantedAccess;
} SYSTEM_HANDLE_TABLE_ENTRY_INFO, * PSYSTEM_HANDLE_TABLE_ENTRY_INFO;

typedef struct _SYSTEM_HANDLE_INFORMATION {
    ULONG NumberOfHandles;
    SYSTEM_HANDLE_TABLE_ENTRY_INFO Handles[1];
} SYSTEM_HANDLE_INFORMATION, * PSYSTEM_HANDLE_INFORMATION;

//
// Forward declarations for undocumented NT APIs
//
typedef enum _MEMORY_INFORMATION_CLASS MEMORY_INFORMATION_CLASS;

NTSYSAPI NTSTATUS NTAPI ZwQuerySystemInformation(
    ULONG SystemInformationClass,
    PVOID SystemInformation,
    ULONG SystemInformationLength,
    PULONG ReturnLength
);

NTSYSAPI NTSTATUS NTAPI ZwQueryVirtualMemory(
    HANDLE ProcessHandle,
    PVOID BaseAddress,
    MEMORY_INFORMATION_CLASS MemoryInformationClass,
    PVOID MemoryInformation,
    SIZE_T MemoryInformationLength,
    PSIZE_T ReturnLength
);

//
// Global variables
//
TRACKED_PROCESS g_ProtectedProcess;
UNICODE_STRING g_TargetProcessName;
PVOID g_CallbackRegistrationHandle = NULL;
HANDLE g_ScannerThreadHandle = NULL;
KEVENT g_ThreadStopEvent;
BOOLEAN g_IsThreadRunning = FALSE;

//=============================================================================
// UTILITY FUNCTIONS
//=============================================================================

/**
 * ExtractFileNameFromPath
 *
 * Extracts the file name from a full path Unicode string.
 *
 * @param Path - Pointer to a Unicode string containing a full path
 * @return Pointer to the file name portion, or empty string if invalid
 */
PCWSTR
ExtractFileNameFromPath(
    _In_ PCUNICODE_STRING Path
)
{
    if (!Path || !Path->Length || !Path->Buffer) {
        return L"";
    }

    // Scan backwards for the last backslash
    USHORT index = Path->Length / sizeof(WCHAR);
    while (index--) {
        if (Path->Buffer[index] == L'\\') {
            return &Path->Buffer[index + 1];
        }
    }

    return Path->Buffer;
}

/**
 * DecodeProcessAccessMask
 *
 * Converts a process access mask into a human-readable string representation.
 *
 * @param AccessMask - The access mask to decode
 * @param Buffer - Output buffer for the decoded string
 * @param BufferSize - Size of the output buffer
 */
VOID
DecodeProcessAccessMask(
    _In_ ULONG AccessMask,
    _Out_writes_(BufferSize) PCHAR Buffer,
    _In_ SIZE_T BufferSize
)
{
    Buffer[0] = '\0';

    if (AccessMask & PROCESS_TERMINATE) {
        RtlStringCchCatA(Buffer, BufferSize, "TERMINATE|");
    }
    if (AccessMask & PROCESS_VM_READ) {
        RtlStringCchCatA(Buffer, BufferSize, "VM_READ|");
    }
    if (AccessMask & PROCESS_VM_WRITE) {
        RtlStringCchCatA(Buffer, BufferSize, "VM_WRITE|");
    }
    if (AccessMask & PROCESS_VM_OPERATION) {
        RtlStringCchCatA(Buffer, BufferSize, "VM_OPERATION|");
    }
    if (AccessMask & PROCESS_SUSPEND_RESUME) {
        RtlStringCchCatA(Buffer, BufferSize, "SUSPEND_RESUME|");
    }

    // Remove trailing pipe character
    SIZE_T length = strlen(Buffer);
    if (length > 0 && Buffer[length - 1] == '|') {
        Buffer[length - 1] = '\0';
    }
}

//=============================================================================
// OBJECT CALLBACK ROUTINE
//=============================================================================

/**
 * ProcessHandlePreOperationCallback
 *
 * Called before a handle to a process object is created or duplicated.
 * This callback strips dangerous access rights from handles targeting our
 * protected process, preventing memory manipulation and termination.
 *
 * @param RegistrationContext - Unused registration context
 * @param OperationInformation - Information about the handle operation
 * @return OB_PREOP_SUCCESS to allow the operation (with modifications)
 */
OB_PREOP_CALLBACK_STATUS
ProcessHandlePreOperationCallback(
    _In_ PVOID RegistrationContext,
    _In_ POB_PRE_OPERATION_INFORMATION OperationInformation
)
{
    UNREFERENCED_PARAMETER(RegistrationContext);

    // Only intercept operations on our protected process
    if (!g_ProtectedProcess.IsActive ||
        (PEPROCESS)OperationInformation->Object != g_ProtectedProcess.ProcessObject) {
        return OB_PREOP_SUCCESS;
    }

    // Enable protection after a grace period to allow process initialization
    if (!g_ProtectedProcess.ProtectionEnabled) {
        LARGE_INTEGER currentTime;
        KeQuerySystemTime(&currentTime);

        LONGLONG elapsedTime = currentTime.QuadPart - g_ProtectedProcess.StartTime.QuadPart;
        if (elapsedTime < PROTECTION_GRACE_PERIOD_100NS) {
            return OB_PREOP_SUCCESS;
        }

        g_ProtectedProcess.ProtectionEnabled = TRUE;
        KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
            "[ProcessProtection] Protection enabled for target process\n"));
    }

    // Only filter handle creation and duplication operations
    if (OperationInformation->Operation != OB_OPERATION_HANDLE_CREATE &&
        OperationInformation->Operation != OB_OPERATION_HANDLE_DUPLICATE) {
        return OB_PREOP_SUCCESS;
    }

    // Define the dangerous access rights we want to block
    ACCESS_MASK dangerousAccessRights =
        PROCESS_VM_READ |
        PROCESS_VM_WRITE |
        PROCESS_VM_OPERATION |
        PROCESS_SUSPEND_RESUME |
        PROCESS_TERMINATE;

    ACCESS_MASK originalAccess =
        OperationInformation->Parameters->CreateHandleInformation.OriginalDesiredAccess;

    // Strip dangerous access rights if requested
    if (originalAccess & dangerousAccessRights) {
        CHAR decodedAccess[128];
        DecodeProcessAccessMask(originalAccess, decodedAccess, sizeof(decodedAccess));

        OperationInformation->Parameters->CreateHandleInformation.DesiredAccess &=
            ~dangerousAccessRights;

        KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
            "[ProcessProtection] Blocked dangerous access rights\n"
            "  Requested: %s\n"
            "  Original:  0x%08X\n"
            "  Modified:  0x%08X\n"
            "========================================\n",
            decodedAccess,
            originalAccess,
            OperationInformation->Parameters->CreateHandleInformation.DesiredAccess));
    }

    return OB_PREOP_SUCCESS;
}

//=============================================================================
// SCANNER THREAD
//=============================================================================

/**
 * PerformHandleScan
 *
 * Scans all system handles to find any that reference our protected process.
 * Logs information about processes that have obtained handles to our target.
 */
VOID
PerformHandleScan(VOID)
{
    NTSTATUS status;
    ULONG bufferSize = INITIAL_HANDLE_BUFFER_SIZE;
    PSYSTEM_HANDLE_INFORMATION handleInfo = NULL;

    // Query system handle information with dynamic buffer sizing
    do {
        handleInfo = ExAllocatePool2(POOL_FLAG_PAGED, bufferSize, 'hScn');
        if (!handleInfo) {
            KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
                "[ProcessProtection] Failed to allocate handle scan buffer\n"));
            return;
        }

        ULONG returnLength = 0;
        status = ZwQuerySystemInformation(
            SystemHandleInformation,
            handleInfo,
            bufferSize,
            &returnLength
        );

        if (status == STATUS_INFO_LENGTH_MISMATCH) {
            ExFreePool(handleInfo);
            handleInfo = NULL;
            bufferSize = returnLength + 4096;
        }

    } while (status == STATUS_INFO_LENGTH_MISMATCH);

    if (!NT_SUCCESS(status) || !handleInfo) {
        KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
            "[ProcessProtection] ZwQuerySystemInformation failed: 0x%08X\n", status));
        if (handleInfo) {
            ExFreePool(handleInfo);
        }
        return;
    }

    BOOLEAN headerPrinted = FALSE;

    // Iterate through all system handles
    for (ULONG i = 0; i < handleInfo->NumberOfHandles; i++) {
        PSYSTEM_HANDLE_TABLE_ENTRY_INFO handleEntry = &handleInfo->Handles[i];

        // Check if this handle references our protected process
        if ((PVOID)handleEntry->Object != g_ProtectedProcess.ProcessObject) {
            continue;
        }

        HANDLE ownerProcessId = (HANDLE)(ULONG_PTR)handleEntry->UniqueProcessId;

        // Ignore System process and our own protected process
        if (ownerProcessId == (HANDLE)4 || ownerProcessId == g_ProtectedProcess.ProcessId) {
            continue;
        }

        // Get information about the process that owns this handle
        PEPROCESS ownerProcess = NULL;
        if (!NT_SUCCESS(PsLookupProcessByProcessId(ownerProcessId, &ownerProcess))) {
            continue;
        }

        PUNICODE_STRING imageName = NULL;
        PCWSTR processName = L"<unknown>";

        if (NT_SUCCESS(SeLocateProcessImageName(ownerProcess, &imageName))) {
            processName = ExtractFileNameFromPath(imageName);
        }

        CHAR decodedAccess[256];
        DecodeProcessAccessMask(handleEntry->GrantedAccess, decodedAccess, sizeof(decodedAccess));

        // Print table header on first detection
        if (!headerPrinted) {
            KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
                "\n==================== HANDLE SCAN RESULTS ====================\n"
                " Protected Process PID: %llu\n"
                "-------------------------------------------------------------\n"
                " %-8s  %-20s  %-10s  %-14s  %s\n"
                "-------------------------------------------------------------\n",
                (ULONG64)g_ProtectedProcess.ProcessId,
                "PID", "PROCESS NAME", "HANDLE", "ACCESS (HEX)", "ACCESS RIGHTS"));
            headerPrinted = TRUE;
        }

        KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
            " %-8llu  %-20ws  0x%-8X  0x%-12X  %s\n",
            (ULONG64)(ULONG_PTR)ownerProcessId,
            processName,
            handleEntry->HandleValue,
            handleEntry->GrantedAccess,
            decodedAccess));

        if (imageName) {
            ExFreePool(imageName);
        }

        ObDereferenceObject(ownerProcess);
    }

    if (headerPrinted) {
        KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
            "-------------------------------------------------------------\n\n"));
    }

    ExFreePool(handleInfo);
}

/**
 * DecodeMemoryProtection
 *
 * Converts memory protection flags into a human-readable string.
 *
 * @param Protection - The protection flags to decode
 * @param Buffer - Output buffer for the decoded string
 * @param BufferSize - Size of the output buffer
 */
VOID
DecodeMemoryProtection(
    _In_ ULONG Protection,
    _Out_writes_(BufferSize) PCHAR Buffer,
    _In_ SIZE_T BufferSize
)
{
    Buffer[0] = '\0';

    // Extract base protection
    ULONG baseProtection = Protection & 0xFF;

    switch (baseProtection) {
    case PAGE_NOACCESS:
        RtlStringCchCatA(Buffer, BufferSize, "NOACCESS");
        break;
    case PAGE_READONLY:
        RtlStringCchCatA(Buffer, BufferSize, "READONLY");
        break;
    case PAGE_READWRITE:
        RtlStringCchCatA(Buffer, BufferSize, "READWRITE");
        break;
    case PAGE_WRITECOPY:
        RtlStringCchCatA(Buffer, BufferSize, "WRITECOPY");
        break;
    case PAGE_EXECUTE:
        RtlStringCchCatA(Buffer, BufferSize, "EXECUTE");
        break;
    case PAGE_EXECUTE_READ:
        RtlStringCchCatA(Buffer, BufferSize, "EXECUTE_READ");
        break;
    case PAGE_EXECUTE_READWRITE:
        RtlStringCchCatA(Buffer, BufferSize, "EXECUTE_READWRITE");
        break;
    case PAGE_EXECUTE_WRITECOPY:
        RtlStringCchCatA(Buffer, BufferSize, "EXECUTE_WRITECOPY");
        break;
    default:
        RtlStringCchPrintfA(Buffer, BufferSize, "0x%X", baseProtection);
        break;
    }

    // Add modifiers
    if (Protection & PAGE_GUARD) {
        RtlStringCchCatA(Buffer, BufferSize, "|GUARD");
    }
    if (Protection & PAGE_NOCACHE) {
        RtlStringCchCatA(Buffer, BufferSize, "|NOCACHE");
    }
    if (Protection & PAGE_WRITECOMBINE) {
        RtlStringCchCatA(Buffer, BufferSize, "|WRITECOMBINE");
    }
}

/**
 * PerformMemoryScan
 *
 * Enumerates all executable memory regions within the protected process
 * and logs their base address, size, protection flags, and type.
 */
VOID
PerformMemoryScan(VOID)
{
    NTSTATUS status;
    HANDLE processHandle;
    CLIENT_ID clientId = { g_ProtectedProcess.ProcessId, NULL };
    OBJECT_ATTRIBUTES objectAttributes;

    InitializeObjectAttributes(&objectAttributes, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);

    // Open the protected process for querying
    status = ZwOpenProcess(
        &processHandle,
        PROCESS_QUERY_INFORMATION | PROCESS_VM_READ,
        &objectAttributes,
        &clientId
    );

    if (!NT_SUCCESS(status)) {
        KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
            "[ProcessProtection] Failed to open process for memory scan: 0x%08X\n", status));
        return;
    }

    KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
        "\n=============== EXECUTABLE MEMORY REGIONS ===============\n"
        " %-18s  %-16s  %-20s  %s\n"
        "---------------------------------------------------------\n",
        "BASE ADDRESS", "REGION SIZE", "PROTECTION", "TYPE"));

    PVOID baseAddress = NULL;

    // Enumerate memory regions
    while (TRUE) {
        MEMORY_BASIC_INFORMATION memoryInfo = { 0 };
        SIZE_T returnLength = 0;

        status = ZwQueryVirtualMemory(
            processHandle,
            baseAddress,
            MemoryBasicInformation,
            &memoryInfo,
            sizeof(memoryInfo),
            &returnLength
        );

        if (!NT_SUCCESS(status)) {
            break;
        }

        // Check if the region has execute permissions
        BOOLEAN isExecutable =
            (memoryInfo.Protect & PAGE_EXECUTE) ||
            (memoryInfo.Protect & PAGE_EXECUTE_READ) ||
            (memoryInfo.Protect & PAGE_EXECUTE_READWRITE) ||
            (memoryInfo.Protect & PAGE_EXECUTE_WRITECOPY);

        if (isExecutable) {
            CHAR decodedProtection[128];
            DecodeMemoryProtection(memoryInfo.Protect, decodedProtection, sizeof(decodedProtection));

            KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
                " 0x%016p  0x%016llX  %-20s  0x%08X\n",
                memoryInfo.BaseAddress,
                (ULONG64)memoryInfo.RegionSize,
                decodedProtection,
                memoryInfo.Type));
        }

        // Move to the next region
        baseAddress = (PVOID)((ULONG_PTR)memoryInfo.BaseAddress + memoryInfo.RegionSize);

        // Stop if we've exceeded user-mode address space
        if ((ULONG_PTR)baseAddress > 0x7FFFFFFFFFFFull) {
            break;
        }
    }

    KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
        "---------------------------------------------------------\n\n"));

    ZwClose(processHandle);
}

/**
 * ScannerThreadRoutine
 *
 * Main thread function that periodically scans for handles and executable
 * memory regions in the protected process.
 *
 * @param StartContext - Unused start context
 */
VOID
ScannerThreadRoutine(
    _In_ PVOID StartContext
)
{
    UNREFERENCED_PARAMETER(StartContext);

    g_IsThreadRunning = TRUE;

    KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
        "[ProcessProtection] Scanner thread started\n"));

    while (TRUE) {
        LARGE_INTEGER waitInterval;
        waitInterval.QuadPart = SCANNER_INTERVAL_100NS;

        // Wait for stop event or timeout
        NTSTATUS waitStatus = KeWaitForSingleObject(
            &g_ThreadStopEvent,
            Executive,
            KernelMode,
            FALSE,
            &waitInterval
        );

        // Exit if stop event was signaled
        if (waitStatus == STATUS_SUCCESS) {
            break;
        }

        // Only scan if protection is active and enabled
        if (!g_ProtectedProcess.IsActive || !g_ProtectedProcess.ProtectionEnabled) {
            continue;
        }

        // Perform the two required scans
        PerformHandleScan();
        PerformMemoryScan();
    }

    g_IsThreadRunning = FALSE;

    KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
        "[ProcessProtection] Scanner thread exiting\n"));

    PsTerminateSystemThread(STATUS_SUCCESS);
}

//=============================================================================
// PROCESS NOTIFICATION ROUTINE
//=============================================================================

/**
 * ProcessNotifyRoutine
 *
 * Called when a process is created or terminated. Tracks the protected
 * process and maintains its state information.
 *
 * @param Process - Pointer to the process object
 * @param ProcessId - Process ID
 * @param CreateInfo - Creation info (NULL on termination)
 */
VOID
ProcessNotifyRoutine(
    _Inout_ PEPROCESS Process,
    _In_ HANDLE ProcessId,
    _Inout_opt_ PPS_CREATE_NOTIFY_INFO CreateInfo
)
{
    // Process creation
    if (CreateInfo) {
        PCWSTR processName = ExtractFileNameFromPath(CreateInfo->ImageFileName);

        UNICODE_STRING currentProcessName;
        RtlInitUnicodeStringEx(&currentProcessName, processName);

        // Check if this is our target process
        if (RtlCompareUnicodeString(&currentProcessName, &g_TargetProcessName, TRUE) == 0) {
            g_ProtectedProcess.IsActive = TRUE;
            g_ProtectedProcess.ProcessId = ProcessId;
            g_ProtectedProcess.ProtectionEnabled = FALSE;

            // Reference the process object to keep it valid
            ObReferenceObjectSafe(Process);
            g_ProtectedProcess.ProcessObject = Process;

            // Copy process name
            g_ProtectedProcess.ProcessName.MaximumLength =
                currentProcessName.Length + sizeof(WCHAR);
            g_ProtectedProcess.ProcessName.Length = 0;
            g_ProtectedProcess.ProcessName.Buffer = ExAllocatePool2(
                POOL_FLAG_NON_PAGED,
                g_ProtectedProcess.ProcessName.MaximumLength,
                'pNam'
            );

            if (g_ProtectedProcess.ProcessName.Buffer) {
                RtlCopyUnicodeString(&g_ProtectedProcess.ProcessName, &currentProcessName);
            }

            KeQuerySystemTime(&g_ProtectedProcess.StartTime);

            KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
                "[ProcessProtection] Target process started: %wZ (PID: %llu)\n",
                &currentProcessName,
                (ULONG64)ProcessId));
        }

        return;
    }

    // Process termination
    if (g_ProtectedProcess.IsActive && g_ProtectedProcess.ProcessId == ProcessId) {
        KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
            "[ProcessProtection] Target process terminated (PID: %llu)\n",
            (ULONG64)ProcessId));

        g_ProtectedProcess.IsActive = FALSE;
        g_ProtectedProcess.ProtectionEnabled = FALSE;

        if (g_ProtectedProcess.ProcessName.Buffer) {
            ExFreePool(g_ProtectedProcess.ProcessName.Buffer);
        }

        if (g_ProtectedProcess.ProcessObject) {
            ObDereferenceObject(g_ProtectedProcess.ProcessObject);
        }

        RtlZeroMemory(&g_ProtectedProcess, sizeof(g_ProtectedProcess));
    }
}

//=============================================================================
// DRIVER ENTRY AND UNLOAD
//=============================================================================

/**
 * DriverUnload
 *
 * Cleans up all resources allocated by the driver.
 *
 * @param DriverObject - Pointer to the driver object
 */
VOID
DriverUnload(
    _In_ PDRIVER_OBJECT DriverObject
)
{
    UNREFERENCED_PARAMETER(DriverObject);

    KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
        "[ProcessProtection] Driver unloading...\n"));

    // Signal scanner thread to stop and wait for it
    KeSetEvent(&g_ThreadStopEvent, IO_NO_INCREMENT, FALSE);
    if (g_ScannerThreadHandle) {
        ZwWaitForSingleObject(g_ScannerThreadHandle, FALSE, NULL);
        ZwClose(g_ScannerThreadHandle);
    }

    // Unregister object callbacks
    if (g_CallbackRegistrationHandle) {
        ObUnRegisterCallbacks(g_CallbackRegistrationHandle);
    }

    // Unregister process notification
    PsSetCreateProcessNotifyRoutineEx(ProcessNotifyRoutine, TRUE);

    KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
        "[ProcessProtection] Driver unloaded successfully\n"));
}

/**
 * DriverEntry
 *
 * Entry point for the driver. Initializes all components and registers
 * callbacks for process protection.
 *
 * @param DriverObject - Pointer to the driver object
 * @param RegistryPath - Registry path for this driver
 * @return STATUS_SUCCESS on success, error code otherwise
 */
NTSTATUS
DriverEntry(
    _In_ PDRIVER_OBJECT DriverObject,
    _In_ PUNICODE_STRING RegistryPath
)
{
    UNREFERENCED_PARAMETER(RegistryPath);
    NTSTATUS status;

    KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
        "[ProcessProtection] Driver loading...\n"));

    // Initialize global state
    RtlZeroMemory(&g_ProtectedProcess, sizeof(g_ProtectedProcess));
    RtlInitUnicodeString(&g_TargetProcessName, L"mspaint.exe");

    // Register process creation/termination notification
    status = PsSetCreateProcessNotifyRoutineEx(ProcessNotifyRoutine, FALSE);
    if (!NT_SUCCESS(status)) {
        KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
            "[ProcessProtection] Failed to register process notify routine: 0x%08X\n", status));
        return status;
    }

    // Register object callback for process handle operations
    OB_OPERATION_REGISTRATION operationRegistration = { 0 };
    operationRegistration.ObjectType = PsProcessType;
    operationRegistration.Operations = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
    operationRegistration.PreOperation = ProcessHandlePreOperationCallback;

    OB_CALLBACK_REGISTRATION callbackRegistration = { 0 };
    callbackRegistration.Version = OB_FLT_REGISTRATION_VERSION;
    callbackRegistration.OperationRegistrationCount = 1;
    callbackRegistration.OperationRegistration = &operationRegistration;
    RtlInitUnicodeString(&callbackRegistration.Altitude, L"7777777");

    status = ObRegisterCallbacks(&callbackRegistration, &g_CallbackRegistrationHandle);
    if (!NT_SUCCESS(status)) {
        KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
            "[ProcessProtection] Failed to register object callbacks: 0x%08X\n", status));
        PsSetCreateProcessNotifyRoutineEx(ProcessNotifyRoutine, TRUE);
        return status;
    }

    // Create scanner thread
    KeInitializeEvent(&g_ThreadStopEvent, NotificationEvent, FALSE);

    OBJECT_ATTRIBUTES threadAttributes;
    InitializeObjectAttributes(&threadAttributes, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);

    status = PsCreateSystemThread(
        &g_ScannerThreadHandle,
        THREAD_ALL_ACCESS,
        &threadAttributes,
        NULL,
        NULL,
        ScannerThreadRoutine,
        NULL
    );

    if (!NT_SUCCESS(status)) {
        KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
            "[ProcessProtection] Failed to create scanner thread: 0x%08X\n", status));
        ObUnRegisterCallbacks(g_CallbackRegistrationHandle);
        PsSetCreateProcessNotifyRoutineEx(ProcessNotifyRoutine, TRUE);
        return status;
    }

    DriverObject->DriverUnload = DriverUnload;

    KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
        "[ProcessProtection] Driver loaded successfully\n"
        "[ProcessProtection] Protecting process: %wZ\n",
        &g_TargetProcessName));

    return STATUS_SUCCESS;
}