# Windows Kernel Process Protection Driver

A kernel driver that protects a target process from memory manipulation, thread injection, and termination attempts. Built to understand how modern anti-cheat systems work under the hood.

## What it does

The driver hooks into the Windows kernel to:
- Monitor when a specific process starts and stops
- Block other processes from getting dangerous handles (read/write memory, terminate, etc)
- Scan for existing handles that bypass the protection
- Log all executable memory regions in the protected process

Basically, it makes it hard to attach a debugger, inject code, or mess with the process memory from userland. This is the foundation of how most game anti-cheats work (EAC, BattlEye, Vanguard, etc).

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                    Protected Process                        │
│                     (e.g. game.exe)                         │
└─────────────────────────────────────────────────────────────┘
                           ▲
                           │ Blocks dangerous operations
                           │
┌─────────────────────────────────────────────────────────────┐
│                  Kernel Driver (Ring 0)                     │
│                                                             │
│  ┌────────────────┐  ┌─────────────────┐  ┌─────────────┐ │
│  │ Process Notify │  │ Object Callback │  │   Scanner   │ │
│  │   Callback     │  │   (Pre-op)      │  │   Thread    │ │
│  └────────────────┘  └─────────────────┘  └─────────────┘ │
│         │                     │                    │        │
│         │ Tracks PID          │ Strips access      │ Every  │
│         │ & EPROCESS          │ rights from        │ 30s    │
│         │                     │ handles            │        │
│         ▼                     ▼                    ▼        │
│  ┌───────────────────────────────────────────────────────┐ │
│  │         g_ProtectedProcess (Global State)            │ │
│  │  • IsActive  • ProcessId  • ProcessObject           │ │
│  └───────────────────────────────────────────────────────┘ │
└─────────────────────────────────────────────────────────────┘
                           │
                           │ All handle requests pass through
                           ▼
┌─────────────────────────────────────────────────────────────┐
│              Userland Attackers (Ring 3)                    │
│  Cheat Engine | x64dbg | Process Hacker | Custom Tools     │
└─────────────────────────────────────────────────────────────┘
```

## Why this matters

Most game cheats work by:
1. Opening the game process with `PROCESS_VM_WRITE`
2. Reading memory to find player positions, health, ammo
3. Writing memory to enable god mode, infinite ammo, etc.
4. Injecting DLLs for more complex hooks (ESP, aimbot)

This driver stops all of that at the kernel level, *before* the handle is even created.

### Real-world equivalent techniques

**Vanguard (Valorant)**: Uses similar object callbacks but runs at boot. More aggressive memory integrity checks.

**EasyAntiCheat**: Combination of handle callbacks + memory scanning + hypervisor checks on supported systems.

**BattlEye**: Similar approach but with additional thread creation callbacks and image load validation.

This driver implements the core handle protection mechanism they all use. Obviously commercial anti-cheats do much more (server-side validation, machine learning, etc), but handle filtering is the first line of defense.

## How it works

### Process tracking
Uses `PsSetCreateProcessNotifyRoutineEx` to get notified when processes start. When it sees the target process (default: mspaint.exe), it keeps track of its PID and EPROCESS object.

The EPROCESS pointer is crucial - we can't just store the PID because it can be reused. We reference the object to keep it valid even if the process terminates.

### Handle protection
Registers an object callback with `ObRegisterCallbacks`. This runs *before* a handle is created, so we can strip dangerous access rights:

```c
ACCESS_MASK dangerousAccessRights =
    PROCESS_VM_READ |          // Blocks ReadProcessMemory
    PROCESS_VM_WRITE |         // Blocks WriteProcessMemory
    PROCESS_VM_OPERATION |     // Blocks VirtualProtectEx, VirtualAllocEx
    PROCESS_SUSPEND_RESUME |   // Blocks thread suspension
    PROCESS_TERMINATE;         // Blocks TerminateProcess
```

There's a 2-second grace period after the process starts to let system components (csrss.exe, smss.exe) initialize it properly. Without this, the protected process won't start at all.

### Handle scanning
A background thread queries `ZwQuerySystemInformation(SystemHandleInformation)` every 30 seconds to find all handles pointing to our protected process.

Why scan if we have callbacks? Because:
- Handles opened *before* protection started still exist
- Some system processes bypass object callbacks
- Handles can be inherited from parent processes
- Kernel drivers can create handles directly

The scan catches everything the callback misses. In production anti-cheat, you'd probably close these handles or track them for behavioral analysis.

### Memory scanning
Same thread also walks the entire address space with `ZwQueryVirtualMemory` looking for executable regions.

This is useful for detecting:
- Injected DLLs (will show up as new RX regions)
- Shellcode (usually RWX pages, big red flag)
- JIT code regions that shouldn't exist
- Memory-mapped files that weren't there at startup

Commercial anti-cheats typically hash the .text section of known DLLs and verify integrity. This driver just logs what's there - you'd extend it to track changes over time.

## Implementation challenges

### Race conditions
There's a window between when the process starts and when protection activates (grace period). An attacker who knows this could get a handle in the first 2 seconds.

Solution: Track all handles opened during grace period and strip permissions retroactively. I didn't implement this to keep code simple, but it's doable.

### Handle inheritance
If a process opens a handle to the protected process, then spawns a child, the child inherits the handle with full permissions. The callback only sees handle *creation*, not inheritance.

Solution: Monitor process creation and check inherited handles. Or use `OBJ_FORCE_ACCESS_CHECK` to force re-validation on inherited handles.

### TOCTOU (Time-of-check-time-of-use)
Handle scan runs every 30 seconds. An attacker could open handle, read memory, close handle all between scans.

Solution: Reduce interval (expensive) or move to event-driven model with `PsSetCreateThreadNotifyRoutine` to detect suspicious thread creation.

### System process exclusions
We have to exclude PID 4 (System) or the protected process deadlocks. But this means kernel-mode code can always get handles.

Solution: None really - if an attacker has kernel access, you've already lost. Focus on preventing privilege escalation exploits.

## Attack surface analysis

What this driver protects against:
- ✅ Cheat Engine, Process Hacker, x64dbg (userland debuggers)
- ✅ Standard DLL injection (CreateRemoteThread, QueueUserApc)
- ✅ Memory editors, trainers, CE tables
- ✅ Process termination, thread suspension

What it doesn't protect against:
- ❌ Kernel-mode cheats (driver vs driver)
- ❌ DKOM (Direct Kernel Object Manipulation via exploits)
- ❌ Hardware-based attacks (DMA, PCIe devices)
- ❌ Code caves in legitimate DLLs
- ❌ Return-oriented programming (ROP)

For production anti-cheat you need:
- Code integrity checks (CI.dll, signing)
- Hypervisor-based protection (VBS/HVCI)
- Stack integrity validation
- Thread context validation
- Server-side heuristics
- Regular updates as attackers find bypasses

## Performance

Handle callback: ~2-5μs per handle creation (negligible)
Handle scan: ~50ms for 10k system handles (30s interval = 0.17% CPU)
Memory scan: ~10ms for typical process (30s interval = 0.03% CPU)

Total overhead: <1% CPU, <10MB memory. Acceptable for anti-cheat use case.

## Building

You need:
- Visual Studio 2019 or later
- Windows Driver Kit (WDK)
- Windows SDK

Open `ProcessProtection.sln` and build. You'll get:
- `Driver.sys` - the kernel driver
- `Usermode.exe` - test program to verify protection works

## Installing

**Warning**: This is a kernel driver. Test it in a VM first. You can brick your system if something goes wrong.

### Enable test signing
```cmd
bcdedit /set testsigning on
```
Reboot, then:
```cmd
sc create ProcessProtection type= kernel binPath= C:\path\to\Driver.sys
sc start ProcessProtection
```

Or just use [OSR Driver Loader](https://www.osronline.com/article.cfm%5Earticle=157.htm) which is easier for testing.

## Testing

1. Start mspaint.exe (or whatever process you configured)
2. Run Usermode.exe as admin
3. Try the tests - they'll attempt to open dangerous handles and verify they're blocked

Use [DebugView](https://learn.microsoft.com/en-us/sysinternals/downloads/debugview) to see driver logs. Enable "Capture Kernel" and look for `[ProcessProtection]` messages.

Expected results:
- Memory read/write: **BLOCKED** ✅
- Process termination: **BLOCKED** ✅
- Thread suspension: **BLOCKED** ✅
- Query information: **ALLOWED** ✅ (non-dangerous)

## Configuration

Change the target process in `driver.c` line 737:
```c
RtlInitUnicodeString(&g_TargetProcessName, L"mspaint.exe");
```

Adjust scan interval at line 39:
```c
#define SCANNER_INTERVAL_100NS -300000000LL  // 30 seconds in 100ns units
```

## What I learned

**Kernel development is unforgiving**: No debugger safety net. BSOD = reboot. Page faults = instant crash. Every pointer access needs validation.

**Windows internals are complex**: EPROCESS layout changes between builds. Undocumented APIs like `SeLocateProcessImageName` work differently on different versions. You need to read NTDLL/NTOSKRNL with IDA to understand how things really work.

**Defense in depth matters**: Handle callbacks alone aren't enough. You need scanning, integrity checks, behavioral analysis. Attackers will find the gaps.

**Performance vs security tradeoff**: More frequent scans = better detection but higher CPU. You have to balance detection latency with system impact.

**Kernel mode isn't enough**: Modern exploits can compromise the kernel. Real anti-cheat needs hypervisor protection, secure boot, attestation to a server that validates everything.

## Limitations

This is a learning project, not production anti-cheat. It doesn't protect against:
- Kernel-mode attackers (obviously)
- Direct manipulation of kernel objects via exploits
- Timing-based attacks during the 30-second scan window
- Handle inheritance from processes that opened handles before protection started

If you're serious about anti-cheat, you need:
- Hypervisor-based protection (VBS, HVCI)
- Attestation to a server
- Thread creation callbacks
- Image load callbacks
- More aggressive memory integrity checks
- Code signing verification
- PatchGuard-friendly implementation
- Self-protection (prevent driver unload/tampering)

This driver demonstrates the basics. Commercial anti-cheat is orders of magnitude more complex.

## Code structure

```
Driver/src/driver.c
├── ProcessNotifyRoutine                  - Tracks target process lifecycle
├── ProcessHandlePreOperationCallback     - Strips dangerous access rights
├── ScannerThreadRoutine                  - Main scanner loop
│   ├── PerformHandleScan()               - Find handles to our process
│   └── PerformMemoryScan()               - Find executable memory regions
└── DriverEntry/Unload                    - Setup and cleanup

Usermode/src/main.cpp
└── Test suite to verify protection works
```

## References

- [Windows Internals 7th Edition](https://www.microsoft.com/en-us/p/windows-internals-part-1-7th-edition/9n8pv2z98jjq) - Essential reading
- [ObRegisterCallbacks documentation](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-obregistercallbacks)
- [Process notify routines](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-pssetcreateprocessnotifyroutineex)
- [ReactOS source](https://github.com/reactos/reactos) - Open-source Windows clone, good for understanding undocumented structures
- [Vergilius Project](https://www.vergiliusproject.com/) - Windows kernel structure definitions
- [UnknownCheats](https://www.unknowncheats.me/) - Game hacking forum with lots of kernel reversing info

## License

Do whatever you want with it. If you use it for something cool, let me know.

---

Built with C, Windows Driver Kit, and lots of BSODs.
