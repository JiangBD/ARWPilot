# ARWPilot
LLM-Aided Directed Symbolic Execution for Windows WDM Driver ARW Detection

![Status](https://img.shields.io/badge/Status-Active%20Development%20(Pre--Release)-blue)
![Target](https://img.shields.io/badge/Target-Windows%20WDM%20(AMD64)-informational)
![Engine](https://img.shields.io/badge/Analysis-angr%20%7C%20Z3%20%7C%20LLM-success)
![Scope](https://img.shields.io/badge/Focus-BYOVD%20%2F%20ARW%20Primitives-critical)

An automated binary analysis and vulnerability research framework for discovering **Arbitrary Kernel/Physical Memory Read/Write (ARW)** primitives in **Windows WDM AMD64 kernel drivers** (`.sys`).

By combining **one-time upfront LLM semantic marking** over decompiled C dispatch handlers with **directed symbolic execution (`angr`)** and **formal SMT verification (`Z3`)**, this system accelerates path exploration without sacrificing soundness—LLM hints guide the search, while the symbolic solver strictly confirms every vulnerability.

> **Repository Notice:** This is the active codebase for an undergraduate cybersecurity graduation dissertation. The system architecture and formal verification design are finalized; core engine modules and reproducible scripts are currently being cleaned and staged for public commit.

---

## Why Focus on Arbitrary Read/Write (ARW)?

* **The Master Primitive of BYOVD Exploitation:** Unrestricted physical or virtual kernel memory read/write enables attackers to defeat KASLR, disable DSE/PPL, tamper with kernel callbacks (e.g., ETW-Ti and minifilters) to blind EDRs, and escalate to `NT AUTHORITY\SYSTEM`.
* **Resilient to Modern Kernel Mitigations:** Unlike classic memory corruption bugs neutralized by SMEP, SMAP, kCFG, and HVCI on Windows 10/11 AMD64, logic-level ARW primitives in IOCTL handlers enable reliable **data-only attacks**.
* **Zero Crash-Only Noise:** Filtering out non-exploitable BSODs aligns directly with real-world driver auditing and blocklisting, while allowing crisp, machine-checkable solver verification.

---

## System Architecture

```text
[ AMD64 WDM .sys ]
        │
        ▼
┌──────────────────────────────┐    ┌────────────────────────────────┐
│ 1. WDM Prep & Decompilation  │───▶│ 2. Upfront LLM Semantic Marking│
│ • ntddk.h parse_type()       │    │ • Frontier LLM scans C ONCE    │
│ • IOCTLance-style IRP harness│    │ • Marks ARW-relevant lines     │
│ • Best-case SimProcedures    │    │ • Hints only (no false alarms) │
└──────────────────────────────┘    └───────────────┬────────────────┘
                                                    │ Map C marks → ICFG / VEX IR
                                                    ▼
┌──────────────────────────────┐    ┌────────────────────────────────┐
│ 4. Automated Z3 Verification │◀───│ 3. Directed angr Exploration   │
│ • User-origin IRP tainting   │    │ • SDSE shortest ICFG distance  │
│ • 8 kernel ARW API sinks     │    │ • Tarjan SCC loop-exit guidance│
│ • 3 formal Read/Write rules  │    │ • Coverage-stall fallback      │
└──────────────────────────────┘    └────────────────────────────────┘
```

### 1. WDM Preparation, Modeling & Decompilation
* **Kernel Type Resolution:** Parses standard Windows kernel headers (`ntddk.h`) via `angr`'s `parse_type()` so `IRP`, `IO_STACK_LOCATION`, and `DEVICE_OBJECT` field accesses resolve cleanly instead of raw pointer offsets.
* **Practical WDM Harness & Stubs:** Uses an IOCTLance-inspired WDM IRP harness paired with lightweight, best-case `ntoskrnl.exe` `SimProcedure` stubs that model nominal non-crashing execution paths to avoid unnecessary error-branch bloat.
* **High-Level Lifting:** Decompiles the recovered `IRP_MJ_DEVICE_CONTROL` handler (and relevant callees) into line-numbered C pseudocode.

### 2. Upfront Commercial LLM Semantic Marking
* **Single-Pass Reasoning:** A frontier commercial LLM API (e.g., GPT, Claude, or Gemini) inspects the decompiled C handler **once upfront**—eliminating per-branch inference overhead and keeping the model operating in high-level C rather than raw assembly.
* **Soundness by Design:** The model flags potentially ARW-relevant code regions (e.g., unchecked user pointers, physical-to-virtual mapping calls, or address/length arithmetic leading to memory-copy sinks) while ignoring logging and constant error paths. Because markings act purely as **search hints**, an imprecise mark can never trigger a false positive.

### 3. Directed Symbolic Execution (`angr`)
* **ICFG Distance Guidance (SDSE):** Maps LLM-marked C regions back to assembly / VEX IR basic blocks on the Interprocedural Control-Flow Graph (ICFG) and prioritizes active states by shortest ICFG edge distance to remaining targets.
* **SCC-Based Loop-Exit Prioritization:** Applies **Tarjan's algorithm** to detect Strongly Connected Components (cycles/loops) on the ICFG—continuing exploration inside marked cycles while prioritizing outgoing exit edges to escape unmarked loops and curb path explosion.
* **Stall Fallback Safeguard:** Temporarily switches to exploratory balancing if basic-block coverage stalls on statically unreachable markings.

### 4. User-Origin Taint & Automated Z3 Verification
To eliminate spurious alerts from uninitialized memory or unmodeled API returns, all user-controlled IRP inputs (`SystemBuffer`, `Type3InputBuffer`, `InputBufferLength`, `OutputBufferLength`, and `IoControlCode`) are explicitly tainted via symbolic naming or `claripy.Annotation`.

When execution reaches any monitored sink—**`MmMapIoSpace`**, **`MmMapIoSpaceEx`**, **`ZwMapViewOfSection`**, **`MmCopyMemory`**, **`MmMapLockedPages`**, **`MmMapLockedPagesSpecifyCache`**, **`MmCopyVirtualMemory`**, **`RtlCopyMemory`**, or a direct symbolic memory dereference—the engine automatically checks formal Z3 satisfiability criteria:

| Primitive | Formal Automated Z3 Verification Criteria |
| :--- | :--- |
| **Arbitrary Read** | (1) Tainted kernel read source address reaches a sink; (2) data read flows back into an attacker-controlled userland output buffer; (3) source address is unconstrained across arbitrary kernel ranges. |
| **Arbitrary Write** | (1) Tainted kernel write destination address reaches a sink; (2) attacker-controlled write value reaches the sink; (3) destination address is unconstrained across arbitrary kernel ranges. |

---

## Core Tech Stack

`Python` · `angr` · `Z3 / claripy` · `Windows WDM Internals (AMD64 / ntddk.h)` · `ICFG / VEX IR Binary Analysis` · `Frontier LLM APIs`

---

## Development & Release Roadmap

- [x] Architecture design, WDM taint model, and formal Z3 ARW verification criteria
- [ ] Core WDM IRP harness, `ntddk.h` type loading, `SimProcedure` stubs, and 8-sink Z3 verifier
- [ ] Decompiled C-to-ICFG block mapper, upfront LLM semantic marker, and SDSE / Tarjan SCC searcher
- [ ] Public source release, reproducible Docker/CLI runner, and evaluation artifacts
