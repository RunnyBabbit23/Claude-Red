## Day 3: Control Flow Integrity (CFG, CET, XFG) (continued, part 2 of 2)

### Key Takeaways

1. **CFG is coarse-grained**: It checks "is the target ANY valid function entry?" — not
   "should THIS call site dispatch to THAT function." This means redirecting a function
   pointer to a different-but-valid function **bypasses CFG**. We proved this in Day 2
   Technique 3 and again in the vtable test above.
2. **CET completely blocks ROP**: Shadow stacks are hardware-enforced — any return address
   mismatch causes immediate termination. Unlike CFG, there is no "allowed" bypass case.
   CET eliminates return-oriented programming entirely on supported hardware.
3. **CFG exit code is 0x80000003**: `__fastfail` executes `int 0x29` which traps to the
   kernel. The process exit code is STATUS_BREAKPOINT (0x80000003), NOT 0xC0000409. The
   exception record contains the detailed fast-fail code (10 for CFG, 37 for CET).
4. **XFG improves CFG with type hashes**: XFG validates that the target function's
   signature matches what the call site expects. This closes the coarse-grained gap.
   However, XFG is OS-managed — there is no public `/guard:xfg` compiler flag.
5. **Data-only attacks bypass all CFI**: Since CFG/CET/XFG only protect control flow
   (function pointers and return addresses), attacks that corrupt data without changing
   code flow remain effective. Example: overwriting an `is_admin` flag or authentication
   token without touching any function pointer.
6. **Layered defense is essential**: CFG handles indirect calls, CET handles returns,
   XFG handles type confusion. No single mechanism covers everything.
7. **Win32k filtering removes massive attack surface**: Browser renderers that block
   win32k.sys syscalls eliminate 1200+ kernel attack surface functions.
8. **IBT (Indirect Branch Tracking)** requires `ENDBR64` at branch targets — backward
   compatible (it's a NOP on older CPUs), but provides forward-edge protection on CET
   hardware.
9. **Kernel shadow stacks** extend CET to ring 0 via VBS/HVCI — even kernel ROP chains
   are detected and cause bugcheck.

### Discussion Questions

1. **Why does CFG allow any valid function, not just compatible types?**

   > CFG uses a single bitmap with 1 bit per 16-byte slot. It only records which
   > addresses are valid function entries — not which functions are valid for a
   > particular call site. Per-call-site validation would require much more metadata
   > and runtime overhead. XFG addresses this with type hashes, but it's still not
   > deployed universally.

2. **How does CET shadow stack affect legitimate exception handling?**

   > Exception unwinding must update both the regular and shadow stacks. The OS
   > exception dispatcher uses `INCSSP` / `RSTORSSP` to adjust the shadow stack
   > during unwinding. `setjmp`/`longjmp` also save/restore shadow stack state.
   > This is handled transparently by the CRT — application code doesn't need changes.

3. **What attack surfaces remain even with CFG + CET + XFG?**

   > Data-only attacks: corrupt `is_admin` flags, authentication tokens, file paths,
   > SQL query strings, or configuration data — none of which involve function pointers
   > or return addresses. Also: JIT-compiled code (if ACG is not enabled), DLL injection
   > (if CIG is not enabled), and kernel attacks via drivers not covered by HVCI.

4. **Can CFI be perfect, or will bypasses always exist?**
   > Perfect CFI requires knowing the complete, precise set of valid targets for every
   > indirect call at every point in execution — essentially a complete program analysis.
   > This is undecidable in general (halting problem). In practice, we can get very close
   > with XFG + CET + ACG + CIG, but novel attack classes (data-only, confused deputies,
   > side channels) will always exist outside the CFI protection model.

