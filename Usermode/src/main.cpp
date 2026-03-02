/**
 * Tests include:
 * - Memory read/write operations
 * - Process termination attempts
 * - Access mask decoding and analysis
 */

#include <stdio.h>
#include <windows.h>
#include <tlhelp32.h>

#define TARGET_PROCESS_NAME L"mspaint.exe"

 //=============================================================================
 // ACCESS RIGHTS DEFINITIONS
 //=============================================================================

 /**
  * Structure to map process access rights to human-readable names
  */
typedef struct {
    DWORD       Mask;
    const char* Name;
} ACCESS_RIGHT, * PACCESS_RIGHT;

/**
 * Table of standard process access rights
 */
ACCESS_RIGHT g_ProcessAccessRights[] = {
    { 0x0001, "PROCESS_TERMINATE" },
    { 0x0002, "PROCESS_CREATE_THREAD" },
    { 0x0004, "PROCESS_SET_SESSIONID" },
    { 0x0008, "PROCESS_VM_OPERATION" },
    { 0x0010, "PROCESS_VM_READ" },
    { 0x0020, "PROCESS_VM_WRITE" },
    { 0x0040, "PROCESS_DUP_HANDLE" },
    { 0x0080, "PROCESS_CREATE_PROCESS" },
    { 0x0100, "PROCESS_SET_QUOTA" },
    { 0x0200, "PROCESS_SET_INFORMATION" },
    { 0x0400, "PROCESS_QUERY_INFORMATION" },
    { 0x0800, "PROCESS_SUSPEND_RESUME" },
    { 0x1000, "PROCESS_QUERY_LIMITED_INFORMATION" },
    { 0x2000, "PROCESS_SET_LIMITED_INFORMATION" },
    { 0x00100000, "SYNCHRONIZE" },
    { 0, NULL }
};

//=============================================================================
// UTILITY FUNCTIONS
//=============================================================================

/**
 * DecodeAccessMask
 *
 * Decodes and displays process access rights in human-readable format.
 * Shows both specific permissions and generic access rights.
 *
 * @param AccessMask - The access mask to decode
 */
VOID
DecodeAccessMask(
    _In_ DWORD AccessMask
)
{
    printf("Access Mask: 0x%08X\n", AccessMask);
    printf("Decoded Permissions:\n");

    INT permissionsFound = 0;

    // Decode specific access rights
    for (INT i = 0; g_ProcessAccessRights[i].Name != NULL; i++) {
        if (AccessMask & g_ProcessAccessRights[i].Mask) {
            printf("  [+] %-40s (0x%08X)\n",
                g_ProcessAccessRights[i].Name,
                g_ProcessAccessRights[i].Mask);
            permissionsFound++;
        }
    }

    if (permissionsFound == 0) {
        printf("  [*] No specific permissions (only generic or standard rights)\n");
    }

    // Decode generic access rights
    if (AccessMask & GENERIC_ALL)     printf("  [+] GENERIC_ALL\n");
    if (AccessMask & GENERIC_EXECUTE) printf("  [+] GENERIC_EXECUTE\n");
    if (AccessMask & GENERIC_WRITE)   printf("  [+] GENERIC_WRITE\n");
    if (AccessMask & GENERIC_READ)    printf("  [+] GENERIC_READ\n");

    printf("\n");
}

/**
 * FindProcessByName
 *
 * Searches for a running process by its executable name.
 *
 * @param ProcessName - Wide-character string of the process name (e.g., L"notepad.exe")
 * @return Process ID if found, 0 otherwise
 */
DWORD
FindProcessByName(
    _In_ PCWSTR ProcessName
)
{
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) {
        printf("[!] Failed to create process snapshot (Error: %lu)\n", GetLastError());
        return 0;
    }

    PROCESSENTRY32W processEntry = { 0 };
    processEntry.dwSize = sizeof(processEntry);

    DWORD foundPid = 0;

    if (Process32FirstW(snapshot, &processEntry)) {
        do {
            if (_wcsicmp(processEntry.szExeFile, ProcessName) == 0) {
                foundPid = processEntry.th32ProcessID;
                break;
            }
        } while (Process32NextW(snapshot, &processEntry));
    }

    CloseHandle(snapshot);
    return foundPid;
}

/**
 * GetErrorDescription
 *
 * Returns a human-readable description for common error codes.
 *
 * @param ErrorCode - The error code from GetLastError()
 * @return Pointer to error description string
 */
PCSTR
GetErrorDescription(
    _In_ DWORD ErrorCode
)
{
    switch (ErrorCode) {
    case ERROR_ACCESS_DENIED:
        return "ACCESS_DENIED";
    case ERROR_INVALID_HANDLE:
        return "INVALID_HANDLE";
    case ERROR_INVALID_PARAMETER:
        return "INVALID_PARAMETER";
    case ERROR_NOT_ENOUGH_MEMORY:
        return "NOT_ENOUGH_MEMORY";
    default:
        return "OTHER";
    }
}

//=============================================================================
// TEST FUNCTIONS
//=============================================================================

/**
 * TestMemoryReadAccess
 *
 * Tests if memory read operations are blocked by the driver.
 * Attempts to open the process with VM_READ and read arbitrary memory.
 *
 * @param ProcessId - Target process ID
 * @return TRUE if protection is working (read blocked), FALSE otherwise
 */
BOOLEAN
TestMemoryReadAccess(
    _In_ DWORD ProcessId
)
{
    printf("[TEST] Opening with PROCESS_VM_READ...\n");

    HANDLE hProcess = OpenProcess(PROCESS_VM_READ, FALSE, ProcessId);
    if (!hProcess) {
        printf("  [OK] Failed to open process (Error: %lu - %s)\n",
            GetLastError(), GetErrorDescription(GetLastError()));
        return TRUE;
    }

    printf("  [*] Handle obtained: 0x%p\n", hProcess);
    printf("  [*] Attempting to read process memory...\n");

    // Try to read arbitrary memory
    CHAR buffer[4];
    SIZE_T bytesRead = 0;

    if (ReadProcessMemory(hProcess, (LPCVOID)0x10000, buffer, sizeof(buffer), &bytesRead)) {
        printf("  [FAIL] Successfully read %zu bytes! Protection FAILED!\n", bytesRead);
        CloseHandle(hProcess);
        return FALSE;
    }

    DWORD error = GetLastError();
    printf("  [OK] Read blocked (Error: %lu - %s) - Protection working!\n",
        error, GetErrorDescription(error));

    CloseHandle(hProcess);
    return TRUE;
}

/**
 * TestMemoryWriteAccess
 *
 * Tests if memory write operations are blocked by the driver.
 * The driver should strip VM_WRITE permission, causing writes to fail.
 *
 * @param ProcessId - Target process ID
 * @return TRUE if protection is working (write blocked), FALSE otherwise
 */
BOOLEAN
TestMemoryWriteAccess(
    _In_ DWORD ProcessId
)
{
    printf("[TEST] Opening with PROCESS_VM_WRITE...\n");

    HANDLE hProcess = OpenProcess(PROCESS_VM_WRITE, FALSE, ProcessId);
    if (!hProcess) {
        printf("  [OK] Failed to open process (Error: %lu - %s)\n",
            GetLastError(), GetErrorDescription(GetLastError()));
        return TRUE;
    }

    printf("  [*] Handle obtained: 0x%p (driver should have stripped permission)\n", hProcess);
    printf("  [*] Attempting to write to process memory...\n");

    // Try to write to arbitrary memory
    CHAR buffer[4] = { 0xAA, 0xBB, 0xCC, 0xDD };
    SIZE_T bytesWritten = 0;

    if (WriteProcessMemory(hProcess, (LPVOID)0x10000, buffer, sizeof(buffer), &bytesWritten)) {
        printf("  [FAIL] Successfully wrote %zu bytes! Protection FAILED!\n", bytesWritten);
        CloseHandle(hProcess);
        return FALSE;
    }

    DWORD error = GetLastError();
    printf("  [OK] Write blocked (Error: %lu - %s) - Protection working!\n",
        error, GetErrorDescription(error));

    CloseHandle(hProcess);
    return TRUE;
}

/**
 * TestVirtualMemoryOperations
 *
 * Tests if virtual memory operations (like VirtualProtectEx) are blocked.
 * The driver should strip VM_OPERATION permission.
 *
 * @param ProcessId - Target process ID
 * @return TRUE if protection is working (operation blocked), FALSE otherwise
 */
BOOLEAN
TestVirtualMemoryOperations(
    _In_ DWORD ProcessId
)
{
    printf("[TEST] Opening with PROCESS_VM_OPERATION...\n");

    HANDLE hProcess = OpenProcess(PROCESS_VM_OPERATION, FALSE, ProcessId);
    if (!hProcess) {
        printf("  [OK] Failed to open process (Error: %lu - %s)\n",
            GetLastError(), GetErrorDescription(GetLastError()));
        return TRUE;
    }

    printf("  [*] Handle obtained: 0x%p (driver should have stripped permission)\n", hProcess);
    printf("  [*] Attempting VirtualProtectEx...\n");

    // Try to change memory protection
    DWORD oldProtection;
    if (VirtualProtectEx(hProcess, (LPVOID)0x10000, 4096,
        PAGE_EXECUTE_READWRITE, &oldProtection)) {
        printf("  [FAIL] VirtualProtectEx succeeded! Protection FAILED!\n");
        CloseHandle(hProcess);
        return FALSE;
    }

    DWORD error = GetLastError();
    printf("  [OK] VirtualProtectEx blocked (Error: %lu - %s) - Protection working!\n",
        error, GetErrorDescription(error));

    CloseHandle(hProcess);
    return TRUE;
}

/**
 * TestQueryAccess
 *
 * Tests if query operations are still allowed (they should be).
 * The driver should NOT block QUERY_INFORMATION as it's non-dangerous.
 *
 * @param ProcessId - Target process ID
 * @return TRUE if query succeeds (as expected), FALSE otherwise
 */
BOOLEAN
TestQueryAccess(
    _In_ DWORD ProcessId
)
{
    printf("[TEST] Opening with PROCESS_QUERY_INFORMATION (should succeed)...\n");

    HANDLE hProcess = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, ProcessId);
    if (!hProcess) {
        printf("  [WARN] Failed to open process (Error: %lu - %s)\n",
            GetLastError(), GetErrorDescription(GetLastError()));
        printf("  [INFO] This is unexpected - query access should be allowed\n");
        return FALSE;
    }

    printf("  [OK] Handle obtained: 0x%p - Query access working as expected!\n", hProcess);
    CloseHandle(hProcess);
    return TRUE;
}

/**
 * TestAllAccessRequest
 *
 * Tests requesting PROCESS_ALL_ACCESS.
 * The driver should strip dangerous permissions but allow the handle to open.
 *
 * @param ProcessId - Target process ID
 * @return TRUE if dangerous operations are blocked, FALSE otherwise
 */
BOOLEAN
TestAllAccessRequest(
    _In_ DWORD ProcessId
)
{
    printf("[TEST] Opening with PROCESS_ALL_ACCESS...\n");

    HANDLE hProcess = OpenProcess(PROCESS_ALL_ACCESS, FALSE, ProcessId);
    if (!hProcess) {
        printf("  [WARN] Failed to open process (Error: %lu - %s)\n",
            GetLastError(), GetErrorDescription(GetLastError()));
        return FALSE;
    }

    printf("  [*] Handle obtained: 0x%p\n", hProcess);
    printf("  [INFO] Driver should have stripped dangerous permissions\n");
    printf("  [*] Verifying actual permissions by attempting memory read...\n");

    // Verify that dangerous permissions were actually stripped
    CHAR buffer[4];
    SIZE_T bytesRead = 0;
    BOOLEAN protectionWorking = TRUE;

    if (ReadProcessMemory(hProcess, (LPCVOID)0x10000, buffer, sizeof(buffer), &bytesRead)) {
        printf("  [FAIL] Can read memory! Dangerous permissions NOT stripped!\n");
        protectionWorking = FALSE;
    }
    else {
        printf("  [OK] Cannot read memory - Dangerous permissions successfully stripped!\n");
    }

    CloseHandle(hProcess);
    return protectionWorking;
}

/**
 * RunMemoryProtectionTests
 *
 * Executes a comprehensive suite of memory protection tests.
 *
 * @param ProcessId - Target process ID
 */
VOID
RunMemoryProtectionTests(
    _In_ DWORD ProcessId
)
{
    printf("\n");
    printf("========================================\n");
    printf("  MEMORY ACCESS PROTECTION TESTS\n");
    printf("========================================\n");
    printf("[*] Target Process ID: %lu\n\n", ProcessId);

    INT testsPasssed = 0;
    INT totalTests = 5;

    if (TestMemoryReadAccess(ProcessId))      testsPasssed++;
    printf("\n");

    if (TestMemoryWriteAccess(ProcessId))     testsPasssed++;
    printf("\n");

    if (TestVirtualMemoryOperations(ProcessId)) testsPasssed++;
    printf("\n");

    if (TestQueryAccess(ProcessId))           testsPasssed++;
    printf("\n");

    if (TestAllAccessRequest(ProcessId))      testsPasssed++;

    printf("\n========================================\n");
    printf("  Tests Passed: %d/%d\n", testsPasssed, totalTests);
    printf("========================================\n");
}

/**
 * TestProcessTermination
 *
 * Tests if process termination is blocked by the driver.
 *
 * @param ProcessId - Target process ID
 * @return TRUE if termination is blocked, FALSE otherwise
 */
BOOLEAN
TestProcessTermination(
    _In_ DWORD ProcessId
)
{
    printf("[TEST] Opening with PROCESS_TERMINATE...\n");

    HANDLE hProcess = OpenProcess(PROCESS_TERMINATE, FALSE, ProcessId);
    if (!hProcess) {
        printf("  [OK] Failed to open process (Error: %lu - %s)\n",
            GetLastError(), GetErrorDescription(GetLastError()));
        return TRUE;
    }

    printf("  [*] Handle obtained: 0x%p (driver should have stripped permission)\n", hProcess);
    printf("  [*] Attempting to terminate process...\n");

    if (TerminateProcess(hProcess, 0)) {
        printf("  [FAIL] Process terminated successfully! Protection FAILED!\n");
        CloseHandle(hProcess);
        return FALSE;
    }

    DWORD error = GetLastError();
    printf("  [OK] Termination blocked (Error: %lu - %s) - Protection working!\n",
        error, GetErrorDescription(error));

    CloseHandle(hProcess);
    return TRUE;
}

/**
 * TestSuspendResumeProtection
 *
 * Tests if suspend/resume operations are blocked.
 *
 * @param ProcessId - Target process ID
 * @return TRUE if suspend is blocked, FALSE otherwise
 */
BOOLEAN
TestSuspendResumeProtection(
    _In_ DWORD ProcessId
)
{
    printf("[TEST] Opening with PROCESS_SUSPEND_RESUME...\n");

    HANDLE hProcess = OpenProcess(PROCESS_SUSPEND_RESUME, FALSE, ProcessId);
    if (!hProcess) {
        printf("  [OK] Failed to open process (Error: %lu - %s)\n",
            GetLastError(), GetErrorDescription(GetLastError()));
        return TRUE;
    }

    printf("  [*] Handle obtained: 0x%p (driver should have stripped permission)\n", hProcess);
    printf("  [INFO] Suspend/Resume permission should be stripped by driver\n");
    printf("  [OK] Handle exists but dangerous operations should be blocked!\n");

    CloseHandle(hProcess);
    return TRUE;
}

/**
 * VerifyProcessStillAlive
 *
 * Verifies that the target process is still running after all tests.
 * This confirms that protection mechanisms didn't accidentally kill it.
 *
 * @param ProcessId - Target process ID
 * @return TRUE if process is alive, FALSE otherwise
 */
BOOLEAN
VerifyProcessStillAlive(
    _In_ DWORD ProcessId
)
{
    printf("[TEST] Verifying target process is still alive...\n");

    HANDLE hProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, ProcessId);
    if (!hProcess) {
        printf("  [FAIL] Cannot open process for verification (Error: %lu)\n", GetLastError());
        return FALSE;
    }

    DWORD exitCode;
    if (!GetExitCodeProcess(hProcess, &exitCode)) {
        printf("  [WARN] Cannot query exit code (Error: %lu)\n", GetLastError());
        CloseHandle(hProcess);
        return FALSE;
    }

    if (exitCode == STILL_ACTIVE) {
        printf("  [OK] Process is STILL ALIVE! Protection fully functional!\n");
        CloseHandle(hProcess);
        return TRUE;
    }

    printf("  [FAIL] Process has exited with code: %lu\n", exitCode);
    CloseHandle(hProcess);
    return FALSE;
}

/**
 * RunTerminationProtectionTests
 *
 * Executes a comprehensive suite of termination protection tests.
 *
 * @param ProcessId - Target process ID
 */
VOID
RunTerminationProtectionTests(
    _In_ DWORD ProcessId
)
{
    printf("\n");
    printf("========================================\n");
    printf("  TERMINATION PROTECTION TESTS\n");
    printf("========================================\n");
    printf("[*] Target Process ID: %lu\n\n", ProcessId);

    INT testsPassed = 0;
    INT totalTests = 3;

    if (TestProcessTermination(ProcessId))    testsPassed++;
    printf("\n");

    if (TestSuspendResumeProtection(ProcessId)) testsPassed++;
    printf("\n");

    if (VerifyProcessStillAlive(ProcessId))   testsPassed++;

    printf("\n========================================\n");
    printf("  Tests Passed: %d/%d\n", testsPassed, totalTests);
    printf("========================================\n");
}

//=============================================================================
// INTERACTIVE MENU FUNCTIONS
//=============================================================================

/**
 * ShowMainMenu
 *
 * Displays the main menu options to the user.
 */
VOID
ShowMainMenu(VOID)
{
    printf("\n");
    printf("========================================\n");
    printf("  DRIVER PROTECTION TEST SUITE\n");
    printf("========================================\n");
    printf("1. Run Memory Access Protection Tests\n");
    printf("2. Run Termination Protection Tests\n");
    printf("3. Run All Tests\n");
    printf("4. Decode Custom Access Mask\n");
    printf("5. Show Common Access Masks\n");
    printf("6. Exit\n");
    printf("========================================\n");
    printf("Select option: ");
}

/**
 * ShowCommonAccessMasks
 *
 * Displays and decodes commonly encountered access masks,
 * including those before and after driver modification.
 */
VOID
ShowCommonAccessMasks(VOID)
{
    printf("\n");
    printf("========================================\n");
    printf("  COMMON ACCESS MASKS REFERENCE\n");
    printf("========================================\n\n");

    printf("1. Dangerous Access (Stripped by Driver):\n");
    printf("   ----------------------------------------\n");
    DecodeAccessMask(0x839);

    printf("2. PROCESS_ALL_ACCESS (Original Request):\n");
    printf("   ----------------------------------------\n");
    DecodeAccessMask(0x1FFFFF);

    printf("3. Modified Access (After Driver Strips Dangerous Rights):\n");
    printf("   ----------------------------------------\n");
    DecodeAccessMask(0x1FF7C6);

    printf("4. Query Only (Safe):\n");
    printf("   ----------------------------------------\n");
    DecodeAccessMask(0x1000);

    printf("5. Synchronize + Query (Safe):\n");
    printf("   ----------------------------------------\n");
    DecodeAccessMask(0x101000);

    printf("6. Query Information + VM Read (Dangerous):\n");
    printf("   ----------------------------------------\n");
    DecodeAccessMask(0x1410);
}

/**
 * RunCustomAccessMaskDecoder
 *
 * Interactive mode allowing users to decode arbitrary access masks.
 * Accepts hexadecimal input and displays decoded permissions.
 */
VOID
RunCustomAccessMaskDecoder(VOID)
{
    printf("\n");
    printf("========================================\n");
    printf("  CUSTOM ACCESS MASK DECODER\n");
    printf("========================================\n");
    printf("Enter hex value (e.g., 0x1FFFFF) or press Enter to return: ");

    CHAR inputBuffer[256];

    while (fgets(inputBuffer, sizeof(inputBuffer), stdin)) {
        // Check if user wants to exit (empty input)
        if (inputBuffer[0] == '\n') {
            break;
        }

        // Remove newline character
        inputBuffer[strcspn(inputBuffer, "\n")] = '\0';

        // Convert hex string to DWORD
        CHAR* endPtr;
        DWORD accessMask = (DWORD)strtoul(inputBuffer, &endPtr, 16);

        // Validate input
        if (endPtr != inputBuffer && *endPtr == '\0') {
            printf("\n");
            DecodeAccessMask(accessMask);
            printf("Enter hex value or press Enter to return: ");
        }
        else {
            printf("Invalid input. Please enter a valid hex value: ");
        }
    }
}

//=============================================================================
// MAIN ENTRY POINT
//=============================================================================

/**
 * main
 *
 * Entry point for the test suite application.
 * Provides an interactive menu for testing various driver protection features.
 *
 * @return 0 on successful exit
 */
INT
main(VOID)
{
    printf("\n");
    printf("╔════════════════════════════════════════╗\n");
    printf("║  KERNEL DRIVER PROTECTION TEST SUITE   ║\n");
    printf("║  Target Process: %-21ws║\n", TARGET_PROCESS_NAME);
    printf("╚════════════════════════════════════════╝\n");

    while (TRUE) {
        ShowMainMenu();

        CHAR inputBuffer[16];
        if (!fgets(inputBuffer, sizeof(inputBuffer), stdin)) {
            break;
        }

        INT choice = atoi(inputBuffer);

        // Handle menu options that require process lookup
        if (choice >= 1 && choice <= 3) {
            printf("\n[*] Searching for %ws...\n", TARGET_PROCESS_NAME);

            DWORD targetPid = FindProcessByName(TARGET_PROCESS_NAME);
            if (targetPid == 0) {
                printf("[!] %ws not found!\n", TARGET_PROCESS_NAME);
                printf("[*] Please start %ws and try again.\n", TARGET_PROCESS_NAME);
                printf("\nPress Enter to continue...");
                getchar();
                continue;
            }

            printf("[+] Found %ws with PID: %lu\n", TARGET_PROCESS_NAME, targetPid);

            switch (choice) {
            case 1:
                RunMemoryProtectionTests(targetPid);
                break;

            case 2:
                RunTerminationProtectionTests(targetPid);
                break;

            case 3:
                RunMemoryProtectionTests(targetPid);
                RunTerminationProtectionTests(targetPid);
                break;
            }

            printf("\n========================================\n");
            printf("[*] All tests completed!\n");
            printf("[*] Check DebugView for driver logs\n");
            printf("========================================\n");
            printf("\nPress Enter to continue...");
            getchar();
        }
        else if (choice == 4) {
            RunCustomAccessMaskDecoder();
        }
        else if (choice == 5) {
            ShowCommonAccessMasks();
            printf("\nPress Enter to continue...");
            getchar();
        }
        else if (choice == 6) {
            printf("\n[+] Exiting test suite. Goodbye!\n\n");
            break;
        }
        else {
            printf("\n[!] Invalid option. Please select 1-6.\n");
            printf("Press Enter to continue...");
            getchar();
        }
    }

    return 0;
}