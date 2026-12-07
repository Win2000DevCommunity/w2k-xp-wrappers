## error

Analysis failed

## code

invalid_request

## category

invalid_input

## message

Analysis input is invalid. Check the arguments and try again.

## retryable

true

## remediation

| Key    | Value                                   |
|--------|-----------------------------------------|
| action | Correct the listed arguments and retry. |

## details.operation

procedure_pseudo_code

## details.issues

| path | reason        | message                                                                                                                                                                                                                                                                                |
|------|---------------|----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
|      | invalid_value | File offset 0x38642 maps to analysis address 0x3fe19242, but no procedure starts at or contains that address in the current Ghidra analysis. Choose an observed procedure with CLI rea search <path> . --kind procedures --mode regex --provider ghidra --json or MCP list_procedures. |

## details.diagnostics.target_path

/tmp/claude-0/msi45/msi.dll

## details.diagnostics.target_sha256

67dc2a393ae31764c090be2aefad3e20220538152157baebf366112166feab23

## details.diagnostics.transport

unix-socket

## details.diagnostics.provider_version

12.1.4

## details.diagnostics.profile_digest

5fb8141f282b82b7a78df6b2d631f00eb93729605b53b333297ebfb4ff03fe9f

## details.diagnostics.run_id

5fc94b88-5518-459f-b68e-5f3de4641b93

## details.diagnostics.runtime_root

/tmp/rea-ghidra-2Ibuyg

## details.diagnostics.endpoint_path

/tmp/rea-ghidra-2Ibuyg/bridge.sock

## details.diagnostics.project_root

/tmp/rea-ghidra-2Ibuyg/project

## details.diagnostics.ghidra_log_path

/tmp/rea-ghidra-2Ibuyg/ghidra.log

## details.diagnostics.script_log_path

/tmp/rea-ghidra-2Ibuyg/script.log

## details.diagnostics.process_id

20485

## details.diagnostics.launch_support

| mode     | stderr                                                                                      | stderr_bytes | stderr_truncated |
|----------|---------------------------------------------------------------------------------------------|--------------|------------------|
| -envvars | NOTE: Picked up JDK_JAVA_OPTIONS: 
Picked up JAVA_TOOL_OPTIONS: 
Picked up _JAVA_OPTIONS: 
 | 91           | false            |
| -vmargs  | NOTE: Picked up JDK_JAVA_OPTIONS: 
Picked up JAVA_TOOL_OPTIONS: 
Picked up _JAVA_OPTIONS: 
 | 91           | false            |

## details.diagnostics.configured_jvm_max_heap

2G

## details.diagnostics.exit_code

null

## details.diagnostics.exit_signal

null

## details.diagnostics.diagnostic_truncated

false

## details.diagnostics.output_incomplete

false

## details.diagnostics.stdout

| Key            | Value                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
|----------------|------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| text           | INFO  Using log config file: jar:file:/home/claude/retools/rea-extract/ghidra_12.1.4_PUBLIC/Ghidra/Framework/Generic/lib/Generic.jar!/generic.log4j.xml (LoggingInitialization)  
INFO  Using log file: /tmp/rea-ghidra-2Ibuyg/ghidra.log (LoggingInitialization)  
INFO  Loading user preferences: /tmp/rea-ghidra-2Ibuyg/config/root-ghidra/ghidra_12.1.4_PUBLIC/preferences (Preferences)  
INFO  Searching for classes... (ClassSearcher)  
INFO  Class search complete (1003 ms) (ClassSearcher)  
INFO  Initializing SSL Context (DefaultSSLContextInitializer)  
INFO  Initializing Random Number Generator... (SecureRandomFactory)  
INFO  Random Number Generator initialization complete: NativePRNGNonBlocking (SecureRandomFactory)  
INFO  Trust manager disabled, cacerts have not been set (DefaultTrustManagerFactory)  
INFO  Starting cache cleanup: /tmp/rea-ghidra-2Ibuyg/cache/root-ghidra/fscache2 (FileCacheMaintenanceDaemon)  
INFO  Finished cache cleanup, estimated storage used: 0 (FileCacheMaintenanceDaemon)  
INFO  Headless startup complete (2579 ms) (AnalyzeHeadless)  
INFO  Class searcher loaded 59 extension points (20 false positives) (ClassSearcher)  
INFO  HEADLESS Script Paths:
    /home/claude/retools/rea-extract/ghidra_12.1.4_PUBLIC/Ghidra/Processors/Atmel/ghidra_scripts
    /home/claude/retools/rea-extract/ghidra_12.1.4_PUBLIC/Ghidra/Processors/PIC/ghidra_scripts
    /home/claude/retools/rea-extract/ghidra_12.1.4_PUBLIC/Ghidra/Features/DecompilerDependent/ghidra_scripts
    /home/claude/retools/rea-extract/ghidra_12.1.4_PUBLIC/Ghidra/Features/FileFormats/ghidra_scripts
    /home/claude/retools/rea-extract/ghidra_12.1.4_PUBLIC/Ghidra/Processors/JVM/ghidra_scripts
    /home/claude/retools/rea-extract/REA/bridge/ghidra
    /home/claude/retools/rea-extract/ghidra_12.1.4_PUBLIC/Ghidra/Debug/Debugger/ghidra_scripts
    /home/claude/retools/rea-extract/ghidra_12.1.4_PUBLIC/Ghidra/Processors/DATA/ghidra_scripts
    /home/claude/retools/rea-extract/ghidra_12.1.4_PUBLIC/Ghidra/Debug/Debugger-rmi-trace/ghidra_scripts
    /home/claude/retools/rea-extract/ghidra_12.1.4_PUBLIC/Ghidra/Processors/8051/ghidra_scripts
    /home/claude/retools/rea-extract/ghidra_12.1.4_PUBLIC/Ghidra/Features/VersionTracking/ghidra_scripts
    /home/claude/retools/rea-extract/ghidra_12.1.4_PUBLIC/Ghidra/Features/SwiftDemangler/ghidra_scripts
    /home/claude/retools/rea-extract/ghidra_12.1.4_PUBLIC/Ghidra/Features/BSim/ghidra_scripts
    /home/claude/retools/rea-extract/ghidra_12.1.4_PUBLIC/Ghidra/Features/SystemEmulation/ghidra_scripts
    /home/claude/retools/rea-extract/ghidra_12.1.4_PUBLIC/Ghidra/Features/PyGhidra/ghidra_scripts
    /home/claude/retools/rea-extract/ghidra_12.1.4_PUBLIC/Ghidra/Features/GnuDemangler/ghidra_scripts
    /home/claude/retools/rea-extract/ghidra_12.1.4_PUBLIC/Ghidra/Features/WildcardAssembler/ghidra_scripts
    /home/claude/retools/rea-extract/ghidra_12.1.4_PUBLIC/Ghidra/Features/MicrosoftCodeAnalyzer/ghidra_scripts
    /home/claude/retools/rea-extract/ghidra_12.1.4_PUBLIC/Ghidra/Features/Decompiler/ghidra_scripts
    /home/claude/retools/rea-extract/ghidra_12.1.4_PUBLIC/Ghidra/Features/Base/ghidra_scripts
    /home/claude/retools/rea-extract/ghidra_12.1.4_PUBLIC/Ghidra/Features/FunctionID/ghidra_scripts
    /home/claude/retools/rea-extract/ghidra_12.1.4_PUBLIC/Ghidra/Features/BytePatterns/ghidra_scripts
    /home/claude/retools/rea-extract/ghidra_12.1.4_PUBLIC/Ghidra/Features/PDB/ghidra_scripts (HeadlessAnalyzer)  
INFO  HEADLESS: execution starts (HeadlessAnalyzer)  
INFO  Creating temporary project: /tmp/rea-ghidra-2Ibuyg/project/rea-project (HeadlessAnalyzer)  
INFO  Creating project: /tmp/rea-ghidra-2Ibuyg/project/rea-project (DefaultProject)  
INFO  REPORT: Processing input files:  (HeadlessAnalyzer)  
INFO       project: /tmp/rea-ghidra-2Ibuyg/project/rea-project (HeadlessAnalyzer)  
INFO  IMPORTING: file:///tmp/rea-ghidra-2Ibuyg/target-67dc2a393ae3.dll (HeadlessAnalyzer)  
INFO  Using Loader: Portable Executable (PE) (ProgramLoader)  
INFO  Using Language/Compiler: x86:LE:32:default:windows (ProgramLoader)  
INFO  Using Library Search Path: [., /bin, /lib, /lib64, /lib/x86_64-linux-gnu, /lib/aarch64-linux-gnu, /usr/bin, /usr/lib, /usr/X11R6/bin, /usr/X11R6/lib, /usr/java/packages/lib, /usr/lib/x86_64-linux-gnu/jni, /usr/lib/x86_64-linux-gnu, /usr/lib/jni] (ProgramLoader)  
INFO  Additional info:
Loading file:///tmp/rea-ghidra-2Ibuyg/target-67dc2a393ae3.dll?MD5=8c22083ed515dc94d575438662f0be6a...
------------------------------------------------

Searching 8 paths for library ADVAPI32.DLL...
Library not found.
------------------------------------------------

Searching 8 paths for library GDI32.DLL...
Library not found.
------------------------------------------------

Searching 8 paths for library KERNEL32.DLL...
Library not found.
------------------------------------------------

Searching 8 paths for library MSVCRT.DLL...
Library not found.
------------------------------------------------

Searching 8 paths for library NTDLL.DLL...
Library not found.
------------------------------------------------

Searching 8 paths for library OLE32.DLL...
Library not found.
------------------------------------------------

Searching 8 paths for library RPCRT4.DLL...
Library not found.
------------------------------------------------

Searching 8 paths for library USER32.DLL...
Library not found.
------------------------------------------------

Linking the External Programs of 'target-67dc2a393ae3.dll' to imported libraries...
  [MSVCRT.DLL] -> not found in project
  [NTDLL.DLL] -> not found in project
  [ADVAPI32.DLL] -> not found in project
  [KERNEL32.DLL] -> not found in project
  [USER32.DLL] -> not found in project
  [GDI32.DLL] -> not found in project
  [RPCRT4.DLL] -> not found in project
  [OLE32.DLL] -> not found in project
------------------------------------------------

 (ProgramLoader)  
INFO  IMPORTING: Loaded 0 additional files (HeadlessAnalyzer)  
INFO  ANALYZING all memory and code: file:///tmp/rea-ghidra-2Ibuyg/target-67dc2a393ae3.dll (HeadlessAnalyzer)  
WARN  Ignoring leading '_' chars on no-return name '___raise_securityfailure' specified in file: /home/claude/retools/rea-extract/ghidra_12.1.4_PUBLIC/Ghidra/Features/Base/data/PEFunctionsThatDoNotReturn (NoReturnFunctionAnalyzer)  
WARN  Ignoring leading '_' chars on no-return name '___report_rangecheckfailure' specified in file: /home/claude/retools/rea-extract/ghidra_12.1.4_PUBLIC/Ghidra/Features/Base/data/PEFunctionsThatDoNotReturn (NoReturnFunctionAnalyzer)  
INFO  Skipping PDB processing: failed to locate PDB file in configured locations (PdbUniversalAnalyzer)  
INFO  Use a script to set the PDB file location. I.e.,
    PdbAnalyzer.setPdbFileOption(currentProgram, new File("/path/to/pdb/file.pdb")); or
    PdbUniversalAnalyzer.setPdbFileOption(currentProgram, new File("/path/to/pdb/file.pdb"));
Or set the symbol server search configuration using:    PdbPlugin.saveSymbolServerServiceConfig(...);
 This must be done using a pre-script (prior to analysis). (PdbUniversalAnalyzer)  
INFO  hit non-returning function, restarting decompiler switch analyzer later (DecompilerSwitchAnalyzer)  
INFO  Packed database cache: /tmp/rea-ghidra-2Ibuyg/cache/root-ghidra/packed-db-cache (PackedDatabaseCache)  
INFO  Applied data type archive: windows_vs12_32 (ApplyDataArchiveAnalyzer)  
INFO  Applied data type archive: windows_vs12_32 (ApplyDataArchiveAnalyzer)  
WARN  java.lang.NumberFormatException: For input string: "" under radix 16 (java
For input string: "" under radix 16)  
INFO  -----------------------------------------------------
    ASCII Strings                              0.978 secs
    Apply Data Archives                        1.103 secs
    Call Convention ID                         0.010 secs
    Call-Fixup Installer                       0.153 secs
    Create Address Tables                      0.705 secs
    Create Address Tables - One Time           0.445 secs
    Create Function                            2.397 secs
    Data Reference                             1.844 secs
    Decompiler Switch Analysis                 6.692 secs
    Decompiler Switch Analysis - One Time      0.815 secs
    Demangler Microsoft                        0.195 secs
    Disassemble                                7.265 secs
    Disassemble Entry Points                   3.336 secs
    Embedded Media                             0.096 secs
    External Entry References                  0.007 secs
    Function ID                                3.708 secs
    Function Start Pre Search                  0.089 secs
    Function Start Search                      0.180 secs
    Function Start Search After Code           0.412 secs
    Function Start Search After Data           0.330 secs
    Non-Returning Functions - Discovered       1.252 secs
    Non-Returning Functions - Known            0.036 secs
    PDB Universal                              0.027 secs
    Reference                                  4.553 secs
    Scalar Operand References                  3.680 secs
    Shared Return Calls                        0.688 secs
    Stack                                     15.492 secs
    Subroutine References                      0.519 secs
    Subroutine References - One Time           0.045 secs
    Windows x86 PE Exception Handling          0.052 secs
    Windows x86 PE RTTI Analyzer               0.012 secs
    Windows x86 Thread Environment Block (TEB) Analyzer     0.018 secs
    WindowsResourceReference                   6.424 secs
    X86 Function Callee Purge                  1.329 secs
    x86 Constant Reference Analyzer           13.514 secs
-----------------------------------------------------
     Total Time   78 secs
-----------------------------------------------------
 (AutoAnalysisManager)  
INFO  REPORT: Analysis succeeded for file: file:///tmp/rea-ghidra-2Ibuyg/target-67dc2a393ae3.dll (HeadlessAnalyzer)  
INFO  REPORT: Execute script: /home/claude/retools/rea-extract/REA/bridge/ghidra/ReaGhidraNoReturnFix.java  (HeadlessAnalyzer)  
INFO  SCRIPT: /home/claude/retools/rea-extract/REA/bridge/ghidra/ReaGhidraNoReturnFix.java (HeadlessAnalyzer)  
INFO  ReaGhidraNoReturnFix.java> REA no-return fix: cleared=0 sites=0 refit=0 (GhidraScript)  
INFO  REPORT: Execute script: /home/claude/retools/rea-extract/REA/bridge/ghidra/ReaGhidraBridge.java '/tmp/rea-ghidra-2Ibuyg/session.json'  (HeadlessAnalyzer)  
INFO  SCRIPT: /home/claude/retools/rea-extract/REA/bridge/ghidra/ReaGhidraBridge.java (HeadlessAnalyzer)  
 |
| bytes          | 10546                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| retained_bytes | 10546                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |

## details.diagnostics.stderr

| Key            | Value                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
|----------------|---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| text           | NOTE: Picked up JDK_JAVA_OPTIONS: 
Picked up JAVA_TOOL_OPTIONS: 
Picked up _JAVA_OPTIONS: 
openjdk version "21.0.12.1" 2026-08-18
OpenJDK Runtime Environment (build 21.0.12.1+1-1-24.04.4-Ubuntu)
OpenJDK 64-Bit Server VM (build 21.0.12.1+1-1-24.04.4-Ubuntu, mixed mode)
java.lang.NumberFormatException: For input string: "" under radix 16
	at java.base/java.lang.NumberFormatException.forInputString(NumberFormatException.java:67)
	at java.base/java.lang.Integer.parseInt(Integer.java:672)
	at WindowsResourceReference.findResource(WindowsResourceReference.java:577)
	at WindowsResourceReference.addResourceTableReferences(WindowsResourceReference.java:522)
	at WindowsResourceReference.run(WindowsResourceReference.java:213)
	at ghidra.app.script.GhidraScript.executeNormal(GhidraScript.java:460)
	at ghidra.app.script.GhidraScript.doExecute(GhidraScript.java:314)
	at ghidra.app.script.GhidraScript.execute(GhidraScript.java:290)
	at ghidra.app.script.GhidraScript.runScript(GhidraScript.java:920)
	at ghidra.app.script.GhidraScript.runScript(GhidraScript.java:830)
	at ghidra.app.plugin.prototype.MicrosoftCodeAnalyzerPlugin.WindowsResourceReferenceAnalyzer.runScript(WindowsResourceReferenceAnalyzer.java:104)
	at ghidra.app.plugin.prototype.MicrosoftCodeAnalyzerPlugin.WindowsResourceReferenceAnalyzer.added(WindowsResourceReferenceAnalyzer.java:72)
	at ghidra.app.plugin.core.analysis.AnalysisScheduler.runAnalyzer(AnalysisScheduler.java:186)
	at ghidra.app.plugin.core.analysis.AnalysisTask.applyTo(AnalysisTask.java:37)
	at ghidra.app.plugin.core.analysis.AnalysisTask.applyTo(AnalysisTask.java:24)
	at ghidra.app.plugin.core.analysis.AutoAnalysisManager$AnalysisTaskWrapper.run(AutoAnalysisManager.java:660)
	at ghidra.app.plugin.core.analysis.AutoAnalysisManager.startAnalysis(AutoAnalysisManager.java:760)
	at ghidra.app.plugin.core.analysis.AutoAnalysisManager.startAnalysis(AutoAnalysisManager.java:639)
	at ghidra.app.plugin.core.analysis.AutoAnalysisManager.startAnalysis(AutoAnalysisManager.java:604)
	at ghidra.app.util.headless.HeadlessAnalyzer.analyzeProgram(HeadlessAnalyzer.java:1052)
	at ghidra.app.util.headless.HeadlessAnalyzer.processFileWithImport(HeadlessAnalyzer.java:1591)
	at ghidra.app.util.headless.HeadlessAnalyzer.processWithLoader(HeadlessAnalyzer.java:1751)
	at ghidra.app.util.headless.HeadlessAnalyzer.processWithImport(HeadlessAnalyzer.java:1692)
	at ghidra.app.util.headless.HeadlessAnalyzer.processWithImport(HeadlessAnalyzer.java:1776)
	at ghidra.app.util.headless.HeadlessAnalyzer.processLocal(HeadlessAnalyzer.java:452)
	at ghidra.app.util.headless.AnalyzeHeadless.launch(AnalyzeHeadless.java:199)
	at ghidra.GhidraLauncher.launch(GhidraLauncher.java:81)
	at ghidra.Ghidra.main(Ghidra.java:54)
 |
| bytes          | 2737                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| retained_bytes | 2737                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |

## details.diagnostics.failure_output.stdout

| Key            | Value |
|----------------|-------|
| text           |       |
| bytes          | 0     |
| retained_bytes | 0     |

## details.diagnostics.failure_output.stderr

| Key            | Value |
|----------------|-------|
| text           |       |
| bytes          | 0     |
| retained_bytes | 0     |

## details.diagnostics.failure_output.complete

true

## details.diagnostics.failure_cause

| Key     | Value                                                                                                                                                                                                                                                                                  |
|---------|----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| name    | GhidraRemoteError                                                                                                                                                                                                                                                                      |
| message | File offset 0x38642 maps to analysis address 0x3fe19242, but no procedure starts at or contains that address in the current Ghidra analysis. Choose an observed procedure with CLI rea search <path> . --kind procedures --mode regex --provider ghidra --json or MCP list_procedures. |
| code    | not_found                                                                                                                                                                                                                                                                              |

## details.diagnostics.failure_kind

remote

## details.diagnostics.failure_message

File offset 0x38642 maps to analysis address 0x3fe19242, but no procedure starts at or contains that address in the current Ghidra analysis. Choose an observed procedure with CLI rea search <path> . --kind procedures --mode regex --provider ghidra --json or MCP list_procedures.

## details.diagnostics.remote_code

not_found

## details.diagnostics.remote_message

File offset 0x38642 maps to analysis address 0x3fe19242, but no procedure starts at or contains that address in the current Ghidra analysis. Choose an observed procedure with CLI rea search <path> . --kind procedures --mode regex --provider ghidra --json or MCP list_procedures.
