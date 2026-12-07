# Making XP-era local RPC services run on Windows 2000 — a diagnostic playbook

This document is written for the developer who, some months from now, points the
ExWrapper suite at the next piece of XP/2003-era software that "requires Windows
XP" and watches its installer or service fall over on Windows 2000 — an antivirus
such as **Avast** or **Kaspersky** (both run a privileged background service that
talks to a UI/installer over local RPC), a game client such as **Steam**, or
anything else built on the same XP-era plumbing.

It has two jobs:

1. Capture the **diagnostic scaffolding** built for the Office 2010 Software
   Protection Platform (osppsvc) work — what it instruments, how to turn it on, and
   how to read it — so you do not have to reinvent it. The scaffolding is compiled
   out of production builds, but the **source is kept on purpose**; this is why.
2. Record the **investigative dead-ends**, above all the *Everyone token default
   DACL* experiment, so you understand why a thing that looks load-bearing was
   removed, and do not "helpfully" put it back.

The osppsvc case is the worked example throughout because it exercised nearly every
W2K↔XP RPC incompatibility at once. The *techniques* generalize; the *specific
fixes* are a menu to pattern-match against.

> Orientation: osppsvc is a closed-source service that registers a **local
> (`ncalrpc`) RPC interface**, keeps a **per-connection security callback**, and is
> driven by a client DLL (`osppc.dll`) hosted inside the MSI installer. Avast's and
> Kaspersky's service↔UI channels and Steam's client↔service helper are the same
> shape: a privileged LPC/RPC server plus an unprivileged caller. If your target
> looks like that, this playbook applies almost line for line.

---

## 1. The shape of the problem

XP-era code calls into `rpcrt4.dll`, `advapi32.dll`, `ntdll.dll` and the Service
Control Manager assuming **XP semantics**. On Windows 2000 the *same* exported
functions are present but behave differently, or a handful of exports are missing
outright. The failures split into two classes:

* **Load-time** — the binary imports an entry point W2K's DLL does not export, so
  it will not even map. Fix: add a **forwarder** to the system DLL pointing at an
  ExWrapper module that implements the entry point (see `tools/extend_pe_exports.py`
  and `tools/augment_*.py`). Nothing is patched on disk beyond the export table; the
  implementation is a real one.

* **Run-time** — everything loads, but a call returns the wrong thing, or a
  security check that passes on XP is refused on W2K. These are the hard ones:
  there is no error at load, the service simply "does not work," and the service is
  a black box. **This is what the scaffolding in §3 exists to see.**

The cardinal rule for the run-time class: **you cannot guess, you must observe.**
Every wrong turn in the osppsvc work came from theorizing about what W2K's RPC
runtime "must" be doing; every correct fix came from a trace or a disassembly that
showed what it *actually* did.

---

## 2. The osppsvc incompatibility matrix (the worked example)

Five distinct W2K↔XP incompatibilities sat between "osppsvc loads" and "the SPP
client opens the token store." Each fix lives in `modules/exrpcrt4/exrpcrt4.c` or
`modules/exsvcauth/exsvcauth.c`, is **scoped to the target process**, and is an
**in-memory / export-forwarder mechanism — no binary is patched on disk.** They are
listed in call order so you can see how a client request threads through them.

| # | Layer | XP behavior | W2K behavior | Fix (and where) |
|---|-------|-------------|--------------|-----------------|
| 1 | Missing exports | `rpcrt4` exports `I_RpcExceptionFilter`, `I_RpcBindingInqLocalClientPID`, `RpcServerInqCallAttributesW` | absent → load failure | forwarders → ExRpcrt4 (`augment_rpcrt4.py`); `RpcServerInqCallAttributesW` is genuinely implemented, not stubbed — the callback (#4) depends on its answer |
| 2 | Client auth QOS | `RpcBindingSetAuthInfoExW` accepts a v2+ `RPC_SECURITY_QOS` | only v1 → `ERROR_INVALID_PARAMETER` | downgrade v2→v1 in the redirect shim |
| 3 | Client mutual auth | tolerates `MUTUAL_AUTH` to a local server with no server credential | refuses the whole bind with `ACCESS_DENIED` before the call dispatches | **clear the `MUTUAL_AUTH` capability bit** in the same shim |
| 4 | Server callback gate | delivers an unauthenticated local call to a callback interface | refuses it first unless `RPC_IF_ALLOW_CALLBACKS_WITH_NO_AUTH` is set | `RpcServerRegisterIfEx` shim ORs the flag in (osppsvc only) |
| 5 | Server port security | a no-descriptor `ncalrpc` port is reachable by local clients | gives it a restrictive default that denies them | **`NtCreatePort` IAT hook** installs a permissive descriptor on the port (osppsvc only) |

Plus the service-account foundation that had to exist before any of this: W2K's
`MSV1_0` has no passwordless logon for `NetworkService`/`LocalService`, so
`modules/exsvcauth` (ExW2kSvc) provides one via an `LsaApLogonUserEx2` shim, an
`advapi32!LsaLookupNames` redirect for the SCM, and an `ObjectName` rewrite to the
`.\` local form. That is what lets osppsvc run as the **real S-1-5-20**, which was
the whole point.

Two fixes deserve special attention because they are counter-intuitive and are the
subject of the next two sections: **why #5 is at `NtCreatePort` and not at the RPC
API**, and **why the port's descriptor carries no owner**. Read §4 before changing
either.

---

## 3. The diagnostic scaffolding — how to use it, and why it stays in the source

Production builds define nothing special; the instrumentation below is wrapped in
`#ifdef EXRPC_SERVER_TRACE` and compiles to nothing. **Do not delete it.** A closed
XP-era service gives you no way to see why it denied a client except by
instrumenting the runtime it calls, and the next service (Avast's, Kaspersky's) will
need exactly this view. Turning it back on is one build flag; rebuilding the
understanding from scratch is a week.

### 3.1 `EXRPC_SERVER_TRACE` — instrumenting the RPC runtime from inside the service

Build it with:

```
bash /tmp/.../bd_fix.sh trace      # passes -DEXRPC_SERVER_TRACE to the ExRpcrt4 compile
```

What it captures, written to **`C:\ORPCLOG.TXT`** (and mirrored to `COM1`):

* **`RpcServerRegisterIfEx`** — the interface flags and the callback pointer, so you
  can see the service register its interface (osppsvc: `flags=0x31`, a callback at a
  fixed address) and confirm the flag fix (#4) took.
* **`NtCreatePort`** — for the service's own endpoint, the port name matched, the
  substituted security descriptor, and **the `NtCreatePort` NTSTATUS** (this is how
  the `INVALID_OWNER` dead-end in §4.2 was caught — the hook fired but the call
  returned non-zero).
* **the interface security callback** — wrapped so each invocation logs its
  **accept/reject verdict**. *This is the single most valuable line in the log:* a
  verdict that never appears means the client was refused **before** the callback —
  i.e. at the port DACL or the auth handshake, not by the service's own logic. The
  entire investigation pivoted on "no verdict logged → look lower."
* **`RpcServerInqCallAttributesW`** — the version/flags the callback asked for and
  the auth level/service reported back, confirming the callback is really consulting
  the live call.

Crucial detail: the trace sink (`ExtLog`) and every adaptation are **filtered to the
target process** (`ExIsOsppsvcProcess()`), so turning the flag on does not spray a
shared logfile from every process in the install chain — `setup.exe`, `msiexec`,
`ose.exe` all load ExRpcrt4 via the forwarders and would otherwise each write. When
you retarget this at Avast/Kaspersky, change that predicate to match the new service
image name and nothing else leaks.

### 3.2 The isolation harness (`slopenx` + the `OTR` boot scripts)

A full Office install is ~30 minutes and has fragile, **unrelated** failure points
(the Office Source Engine `ose.exe` attach is ~30–50 % flaky on W2K). Debugging an
RPC-auth question through it is miserable. The harness instead:

* registers the real service against its installed binary (`mkosppsvc.exe` →
  `OSPPSVC.EXE`, `ObjectName=.\NetworkService`), starts it, and runs a **client
  probe** (`slopenx.exe`) that replays the real client's binding calls — all in a
  ~6-minute boot (`run_otrNN.sh`).
* The probe is **parameterized by auth mode** (`asis` / `noauth` / `nomutual` /
  `connect`). Running the matrix against one service instance is what pinned
  incompatibility #3: `asis` (mutual) failed with `ACCESS_DENIED` and no callback
  verdict, while `noauth`, `nomutual` and `connect` all succeeded with the callback
  accepting. One table, one boot, and the culprit (mutual auth) was unambiguous.

Harness gotcha, documented so you don't lose an afternoon to it: deleting and
re-creating a service in **one** boot leaves it `marked-for-delete` and the
re-`CreateService` fails with *"service name invalid"* (2185). Always do a **purge
boot** (svcdel + power-cycle) *before* the probe boot — `run_otr27.sh` onward does
this. The same applies to the full install (`run_installNN.sh` purges first).

### 3.3 `fatdel.py`

Unrelated but worth flagging: `tools`/VM `fatdel.py` had a `_os` vs `os` typo that
made every delete throw and silently no-op (the callers used `&& echo`, which
swallowed it). This masked a stale `ORPCLOG.TXT` for a whole cycle — a fresh trace
was actually appended to old content and read as if current. Fixed now; the lesson
is to **verify a "cleanup" step actually did something**, especially when a later
read depends on it.

---

## 4. The investigative dead-ends — kept on the record so they are not repeated

### 4.1 Why the port fix is at `NtCreatePort` and not at `RpcServerUseProtseqEp`

The obvious place to give osppsvc's port a reachable descriptor is its own
`RpcServerUseProtseqEpW` call — intercept it, swap the `NULL` descriptor for a
permissive one. **This does not work on Windows 2000.** Passing *any* non-NULL
descriptor there returns **`RPC_S_DUPLICATE_ENDPOINT` (0x6cc)** on the very first
call, and the service fails to start (MSI 1920). It was reproduced with both a
self-relative and an absolute descriptor; the form is irrelevant, the rejection is
inherent to that code path on W2K.

Disassembly of W2K's `rpcrt4` (see the `NtCreatePort` call site) showed *why* a lower
hook is both possible and correct: `RpcServerUseProtseqEp` copies its descriptor
argument **verbatim into the `OBJECT_ATTRIBUTES.SecurityDescriptor`** it hands to
`ntdll!NtCreatePort`. So the port's DACL is decided at `NtCreatePort`, one layer
below the endpoint-registration bookkeeping that produces the duplicate error.
Hooking `rpcrt4`'s **import** of `NtCreatePort` (in memory, IAT patch, target process
only) lets us set the descriptor where it actually lands, with the duplicate-endpoint
logic out of the picture. That is fix #5.

Takeaway for the next service: **when an API-level interception is rejected, find the
kernel call it fronts and intercept there** — but only after a trace/disassembly
proves the call chain, never on a hunch.

### 4.2 Why the port descriptor has **no owner**

The first working-looking descriptor set `Owner = Group = SYSTEM (S-1-5-18)`.
`NtCreatePort` then failed — the hook fired (trace confirmed the substitution) but
returned non-zero and osppsvc entered a start/fail/restart cascade. Reason: osppsvc
runs as **NetworkService**, which does not hold `SeRestorePrivilege`, so it may not
stamp a new object with an owner other than itself; a foreign owner yields
`STATUS_INVALID_OWNER`. The fix is a descriptor with **`Owner`/`Group` NULL** and
only the DACL set — the kernel then assigns the creator's own token as owner and
keeps our DACL. If you give a service's object a descriptor, **never hardcode an
owner the service's account cannot set.**

### 4.3 Why the "Everyone token default DACL" in ExW2kSvc was removed

This is the one the suite's author (future-you) is most likely to re-add by reflex,
so here is the full story.

**What it was.** `ExsAllocDefaultDacl()` (in `modules/exsvcauth/exsvcauth.c`) builds
the *default DACL* carried by the synthesized `NetworkService` token. For a while it
granted **Everyone (S-1-1-0)** full control, in addition to the account itself and
LocalSystem.

**Why it was tried.** A kernel object created with a `NULL` security descriptor
normally inherits its **creating token's default DACL** (standard object-manager
behavior). osppsvc opens its SPP port with a NULL descriptor, so the hypothesis was:
widen the token default DACL to include the install client and the port becomes
reachable — a clean, W2K-native fix with no RPC hooking at all.

**Why it does not work, and was removed.** It had **no effect** on port
reachability. Testing (install reached osppsvc, client still refused with
`0xc0000022`, callback never entered) plus the `rpcrt4` disassembly showed that the
W2K RPC runtime does **not** let a NULL-descriptor `ncalrpc` port fall through to the
token default DACL — it stamps the port with a **restrictive default of its own**.
The token-DACL widening changed the DACL of *other* objects osppsvc creates but
never the SPP port, so it bought nothing for the actual problem while **broadening
the service's security surface** (every no-descriptor object osppsvc makes would be
Everyone-accessible). The real port fix is #5 (`NtCreatePort`), which sets the port's
DACL **directly** and makes the token DACL irrelevant to it.

So `ExsAllocDefaultDacl` is restored to the XP service-account shape — **the account
itself + LocalSystem, no Everyone**. If a future service genuinely *does* rely on the
token default DACL for one of its objects, re-add a grant **narrowed to that
object's need and that principal**, never a blanket Everyone, and prove it with a
trace first.

**General lesson.** Before deciding *where* to apply a security fix for a service's
object, establish **where that object's security actually comes from** — the token
default DACL, a descriptor the service passes, or a runtime-specific default. For
NULL-descriptor `ncalrpc` ports on W2K the answer is "a runtime default," so the fix
must be at creation time (`NtCreatePort`), not in the token.

---

## 5. Checklist for the next XP-era service on W2K

1. **Does it load?** If not, diff its imports against W2K's exports; add forwarders
   for the missing XP entry points (`extend_pe_exports.py`). Implement them for
   real.
2. **Does the service start as its intended account?** For `NetworkService` /
   `LocalService`, ExW2kSvc already provides the passwordless logon, SCM name
   resolution and `ObjectName` rewrite. Confirm the service runs as the real SID.
3. **Does the client reach it?** Turn on the trace build and read `ORPCLOG.TXT`:
   * No **callback verdict** logged → the client is refused *below* the service's
     own logic. Look at (a) the **port DACL** — hook `NtCreatePort` if the port is
     opened with no descriptor, remembering §4.1 and §4.2 — and (b) the **auth
     handshake** — a `MUTUAL_AUTH` request to a server with no registered auth info
     is refused on W2K (§2 #3), as is an unauthenticated local call to a callback
     interface without `ALLOW_CALLBACKS_WITH_NO_AUTH` (#4).
   * A verdict that says **reject** → now it is the service's own decision; inspect
     what `RpcServerInqCallAttributesW` reports to it.
4. **Iterate on the 6-minute harness, not the 30-minute installer.** Build the
   equivalent of `slopenx` for the new client and run the auth-mode matrix.
5. **Keep every adaptation scoped to the target process and in memory.** No binary
   on disk is patched; the predicate that scopes the shims is the one thing you
   change per service.
6. **Leave the scaffolding in.** Ship with it `#ifdef`-ed out, not deleted.
