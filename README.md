# Demo Port Scanner Free Open Source Version Release

A small multi threaded port scanner using Winsock API, with this Delphi example we will show you how to use the Winsock API to make a port scanner for a a target Host, this will automatically resolve the IP from DNS/Host and do a fast scan for a specified port list. Show at the end the port list opened/closed at your configuration with detailled information about port type.
Its a command line application that can be configured with Data file and or set parameter from a batch file. An example how to use attached to the source.

 ADVANCED :
 |--------------------------------------------------|
 | - Scan a multiple posts on multiple hosts.       |
 | - Can do scan for a range ports (From->To).      |
 | - Can Check only the specified port.             |
 | - Automatique Resolve IP from DNS/Hosts.         |
 | - Possibility to load data from file.            |
 | - Command line application.                      |
 | - Fast when resolving host & scanning.           |
 | - Multi Threading.                               |
 | - Advanced and freeware open source version. :D  |
 | - Show details about port type.                  |
 |--------------------------------------------------|

  Coded by Hs32-Idir
     http://www.Hs32-Idir.tk
CONTENT
  1. Summary
  2. Critical bugs fixed
  3. Performance / efficiency changes
  4. Robustness and parsing fixes
  5. Behavior changes the user can see
  6. Tuning constants
  7. Compatibility note

--------------------------------------------------------------------------------
1. SUMMARY
--------------------------------------------------------------------------------
The scanner worked but had real defects: all threads shared one global record,
so scans overwrote each other; the program never exited; every port started and
stopped Winsock; DNS was resolved for every single port; random Sleep() calls
slowed everything down; connect() could block for about 20 seconds on a filtered
port; thread handles were leaked; and the console output could be mixed between
threads.

The rewritten source keeps the original author header, naming style, variable
names, resources strings, messages, CLI and output format. Only the faulty
mechanics were replaced.

Result after the fix:
  - 100 closed ports on localhost  : 1.09 s
  - 1000 closed ports on localhost : 4.30 s
  - "test.cmd" scan (eilo.org 50-80, only opened): 1.22 s, port 80 Opened
  - the program now exits by itself (the old exe never exited)
  - output lines are never mixed between threads

--------------------------------------------------------------------------------
2. CRITICAL BUGS FIXED
--------------------------------------------------------------------------------

2.1 Shared global record between all threads
    Problem : SetSocketInfo (and SetDataInfo) were single global records. Every
              port thread received a pointer to the SAME record, so a new port
              could overwrite the host/port of a thread that had not started yet.
              Results could be wrong (port X shown with port Y) or the scan could
              produce inconsistent output.
    Impact  : Data race, wrong results, possible crashes.
    Fix     : One record is allocated per port with New() before CreateThread().
              SocksThread() copies the fields into locals and immediately calls
              Dispose(). The port thread now owns its own data.
    Code    : SocksThread(), SplitePort(), HandleCheckData().

2.2 CloseMainThread() used TerminateThread on itself
    Problem : CloseMainThread() called
                GetExitCodeThread(GetCurrentThread, Result);
                TerminateThread(GetCurrentThread, Result);
              TerminateThread() is not a normal way to end a thread. It does not
              run cleanup and can leave Winsock / heap / critical sections in an
              unstable state, especially with several threads.
    Impact  : Undefined behavior, potential corruption on exit.
    Fix     : CloseMainThread() was removed. Thread functions simply return; the
              creator waits on the handle and closes it.

2.3 WSAStartup / WSACleanup in every thread
    Problem : Each SocksThread called WSAStartup() and each one called
              WSACleanup(). Besides being slow, a WSACleanup() from one thread
              can tear down Winsock while other threads are still scanning.
    Impact  : Slow start, random socket failures under load.
    Fix     : WSAStartup() is called once in the main program, WSACleanup() once
              after all threads are joined.
    Code    : main block (IsMultiThread / WSAStartup), SocksThread().

2.4 DNS resolved for every port, and the displayed IP did not match the used IP
    Problem : gethostbyname() was called inside every port thread, so a scan of
              100 ports sent 100 DNS requests. Additionally, sin_addr was built
              from the FIRST address of h_addr_list while AddressIP was filled
              from the LAST entry of the address loop. With a plain IP as host,
              AddressIP stayed empty, producing output like "[ 127.0.0.1/ ]".
    Impact  : Very slow scans, inconsistent "[ host/ip ]" output.
    Fix     : The host is resolved once per host in SplitePort() before the port
              threads start. The resolved IP is stored in the per-port record and
              displayed consistently. If the host is already an IP literal, it is
              used as the display IP too.
    Code    : SplitePort(), TSocketInfo.SocksIP.

2.5 Blocking connect() with the OS default timeout
    Problem : A blocking connect() to a filtered/dropped port waits for the
              Windows TCP timeout (about 20 seconds). With many ports this makes
              the scanner appear frozen.
    Impact  : Extremely slow scans on filtered targets.
    Fix     : The socket is switched to non-blocking (ioctlsocket FIONBIO).
              connect() is followed by select() with a 1 second timeout, then
              SO_ERROR is checked with getsockopt().
              Windows-specific detail: a FAILED non-blocking connect is signaled
              in exceptfds, not only in writefds. The select() call now passes
              both a write set and an exception set, otherwise a refused port
              always waited the full timeout.
    Code    : SocksThread(), constants HSIDIR_TIMEOUT.

2.6 Unbounded thread creation and leaked thread handles
    Problem : One thread was created per port with no limit, and the returned
              HANDLE was never closed. A 0-65535 scan could create 65536 threads
              (each reserving stack) and leak every handle.
    Impact  : Resource exhaustion, possible "not enough memory" or handle limit.
    Fix     : Concurrency is capped by MAX_SCAN_THREADS (256). Handles are
              collected in a local array; when the array is full the code waits
              for the group and closes every handle. Because WaitForMultipleObjects
              accepts at most 64 handles per call, WaitThreads() waits in chunks
              of 64. The scan threads use a small 128 KB stack (HSIDIR_STACK)
              since they are light.
    Code    : WaitThreads(), SplitePort(), HandleCheckData(), constants
              MAX_SCAN_THREADS / MAX_HOST_THREADS / HSIDIR_STACK.

2.7 Main thread freed the port list while worker threads were using it
    Problem : The main code created the HandleCheckData thread, did
              "Sleep(Random(300)); TempData.Free;" and the no-argument path did
              "SpliteData.Clear;" (calling Clear on the FUNCTION RESULT, which
              leaked the list and did not touch the real one). Worker threads
              could still read PortList after it was freed, or the list could
              simply be lost.
    Impact  : Use-after-free, crash, lost data.
    Fix     : TempData is freed only after the HandleCheckData thread has been
              joined with WaitForSingleObject(). The SpliteData() result is
              assigned to TempData and freed normally with TempData.Free.
    Code    : main block, SpliteData().

2.8 Program never exited
    Problem : After starting the scan, the main thread entered
              "while GetMessage(MsG,0,0,0) do ..." with no window and no code
              posting WM_QUIT. The old binary never returned: a 12 second timeout
              on the old exe ended with exit code 124 (still running).
    Impact  : test.cmd / batch scripts hang after the scan.
    Fix     : The message loop was removed. The main thread waits for the scan
              thread, frees data, calls WSACleanup(), deletes the critical
              section and calls Halt(0). A final "End Scanning" line is printed.
    Code    : main block.

2.9 IsMultiThread was not set
    Problem : The program used raw CreateThread() while Delphi strings, records
              with strings and the custom TStringList were allocated inside the
              threads. In Delphi, the memory manager needs IsMultiThread = True
              for that; otherwise heap corruption is possible.
    Impact  : Random crashes / corrupted heap.
    Fix     : IsMultiThread := True; is set once at startup, before any thread.
    Code    : main block.

2.10 Console output mixed between threads
    Problem : Every thread called WriteLn() concurrently. Console I/O in the RTL
              is not synchronized, so lines could be interleaved or truncated.
    Impact  : Unreadable scan output.
    Fix     : WriteResult() prints one line under a TRTLCriticalSection
              (HsIdirLock), initialized at startup and deleted at exit.
    Code    : WriteResult(), main block.

--------------------------------------------------------------------------------
3. PERFORMANCE / EFFICIENCY CHANGES
--------------------------------------------------------------------------------

3.1 Removed all artificial delays
    - Sleep(Random(515)) in SocksThread
    - Sleep(Random(50)) between port thread creations
    - Sleep(Random(300)) after starting the scan thread
    - Random() and Randomize() are no longer used for timing
    Reason : They added up to ~0.5 s and more per port for no reason.

3.2 One DNS resolution per host instead of per port
    A host with 1000 ports now sends 1 DNS request instead of 1000.
    Hostnames (e.g. localhost, eilo.org) and plain IPs both work.

3.3 Non-blocking connect with a short timeout
    Filtered ports now cost at most HSIDIR_TIMEOUT (1 second), not the Windows
    TCP timeout (about 20 seconds). Refused ports are detected as soon as the
    exception set is signaled.

3.4 Higher parallelism
    Up to 256 port connections at the same time per host (was one thread per
    port with no limit, then a slow serialized creation due to sleeps).
    The wait API limit of 64 handles is handled by chunked waits.

3.5 Small thread stacks
    Scan threads are created with a 128 KB stack (HSIDIR_STACK) instead of the
    default 1 MB reservation, so 256 concurrent threads stay cheap.

3.6 Clean sockets and handles
    closesocket() is always called (including on early exits), thread handles
    are closed after waiting, and Winsock is started/stopped only once.

Measured on this machine (Windows 10, 32-bit exe):
    100 closed ports, localhost   : 1.09 s
    1000 closed ports, localhost  : 4.30 s
    test.cmd equivalent (eilo.org, 50-80, -s-o) : 1.22 s, port 80 Opened
    old exe, same scan            : never exits (timeout -> 124)

Note about the 1 second floor: on Windows, a closed loopback port takes about
2 seconds at the OS level to report refusal. The scanner caps the wait at 1
second and reports the port as Closed, which is why a batch of closed ports
costs about 1 second regardless of how many are scanned concurrently.

--------------------------------------------------------------------------------
4. ROBUSTNESS AND PARSING FIXES
--------------------------------------------------------------------------------

4.1 Port list counter was a Byte
    Problem : COUNT:Byte counted the port list entries. More than 255 entries
              (or a wrong count) broke the parse loop.
    Fix     : The list is now parsed with "while Pos(',', PortRange) > 0 do"
              and Delete()/Copy(), no fixed counter.

4.2 Port range limit was 65536
    Problem : Results of Val() were compared to 65536, but a valid port is
              0..65535. "65536" was accepted and then failed at connect time.
    Fix     : All checks use HSIDIR_PORT_MAX = 65535; out-of-range values are
              corrected and reported with the original messages.

4.3 Reversed ranges (e.g. 100-50)
    Problem : The old code reported the range and then set A := B - 1, scanning
              only two ports instead of the corrected range.
    Fix     : The range is reported, then A and B are swapped, so 100-50 really
              scans 50..100.

4.4 Invalid numbers and empty input
    Problem : Val() reused the value variable as the error index
              (Val(sPort, Port, Port)), so the parsed value could be replaced by
              an error position. An empty port string also caused an access to
              PortRange[Length(PortRange)].
    Fix     : A separate ErrPos variable is used for Val(); a bad value is
              treated as invalid and reported with INVALID_MP / INVALID_PRT.
              Empty PortRange and empty lines are ignored.

4.5 Command line parsing
    Problem : The loop went from 0 to ParamCount (out of bounds for ParamStr),
              ParamStr(C+1) was read even when C was the last argument, and
              Pos('-h', ...) matched anywhere inside an argument. With no -s
              option nothing was scanned at all. "-h" without "-p" produced no
              clean error.
    Fix     : Loop 1..ParamCount, exact matches for -h/-p/-H/-P/-? and "help"
              (case-insensitive for help), -s-x read from the 4th character,
              default show mode is "all" when -s is absent, and a missing -p
              prints a message and exits with code 1.

4.6 Data.Txt missing
    Problem : SpliteData() called LoadFromFile directly; a missing Data.Txt
              raised an exception.
    Fix     : FileExists('Data.Txt') is checked first; a message is printed and
              the program exits cleanly.

4.7 Options shown by default
    Problem : Without -s-a/-s-o/-s-c the old program scanned nothing and then
              hung in its message loop.
    Fix     : With no -s option the scanner behaves like -s-a (show all), which
              matches the documented default behavior of the scan.

4.8 Host lines without a comma
    Problem : A Data.Txt line without a comma was split with Pos() = 0, producing
              garbage host/port values.
    Fix     : Such lines are skipped; host and port fields are Trim()-ed.

4.9 GetPortType() parsed the port with the wrong error variable
    Fix     : Separate ErrPos in GetPortType() so the "Any" description and the
              known port table stay correct.

--------------------------------------------------------------------------------
5. BEHAVIOR CHANGES THE USER CAN SEE
--------------------------------------------------------------------------------
  - The program terminates by itself and returns exit code 0 after a scan.
  - The program prints an "End Scanning" footer.
  - No -s option => same output as -s-a.
  - Missing -p with -h => clear message, exit code 1.
  - Missing Data.Txt => clear message, clean exit.
  - Invalid range 100-50 => original warning message, then the range 50-100 is
    actually scanned.
  - "[ host/ip ]" always contains the IP, including when the host is already an
    IP literal (previously it could be "[ host/ ]").
  - Output lines are never interleaved between threads.

Tests performed:
  - -? and "help"             : help printed, program exits.
  - -h localhost -p 135       : DNS resolved, "[ localhost/127.0.0.1 ] ... Opened".
  - -h 127.0.0.1 -p 1-100     : 100 lines, correct Closed status, 1.09 s.
  - -h 127.0.0.1 -p 1-1000    : 4.30 s, opened ports 135 and 445 detected.
  - -h 127.0.0.1 -p 100-50    : warning printed, corrected range scanned.
  - -h 127.0.0.1 -p 70000     : INVALID_PRT message, corrected to 65535.
  - -h 127.0.0.1 -p abc       : INVALID_MP message, corrected port used.
  - -h 127.0.0.1 (no -p)      : clear message, exit code 1.
  - No arguments (Data.txt)   : both hosts scanned, eilo.org resolved to
                                144.76.39.241, scan completed.
  - Multi-host Data.txt       : 3 hosts processed in parallel without crash or
                                mixed output.
  - test.cmd equivalent       : eilo.org 50-80 -s-o, 1.22 s, port 80 Opened,
                                exit code 0.
  - Old exe same scan         : still running after 12 s (proves the old hang).

--------------------------------------------------------------------------------
6. TUNING CONSTANTS
--------------------------------------------------------------------------------
  HSIDIR_TIMEOUT   = 1000    ms waited for a port answer (per connection).
  MAX_SCAN_THREADS = 256     ports scanned at the same time per host.
  MAX_HOST_THREADS = 8       hosts scanned at the same time.
  HSIDIR_STACK     = 131072  stack size (bytes) of a scan thread.
  HSIDIR_PORT_MAX  = 65535   highest valid port.

  Lower HSIDIR_TIMEOUT for speed on fast networks, raise it for high-latency
  targets. Raise MAX_SCAN_THREADS for more parallelism if memory allows.

--------------------------------------------------------------------------------
7. COMPATIBILITY NOTE
--------------------------------------------------------------------------------
  Verified with Borland Delphi 7 (dcc32 15.0) only.
  The source still uses the ANSI string/PChar style of Delphi 7. When compiling
  with Delphi 10 Seattle or newer (Unicode), PChar becomes PWideChar while the
  Winsock functions (gethostbyname, inet_addr, etc.) still expect PAnsiChar, so
  explicit PAnsiChar casts would be needed. This port was not done or tested.

