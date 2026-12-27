# PerfScope

Performance observability / management app for **iPhone15,2 (A16, T8120) / iOS 27.0.1 (24A446)**.

Phase 1 (read-only) — everything is probes + snapshots, no writes:

- Terminus (ANE) kernel read/write session + wide sandbox tokens
- HID vendor sensors (`IOHIDEventSystemClient`): SoC/PMU/charger temperatures (page 0xff00 usage 5),
  rails voltage/current (page 0xff08 usage 2/3), with SMC-key names from LocationID
- IOPS power sources + external adapter details, UIDevice battery state
- thermalState / low power mode / `com.apple.system.thermalpressurelevel`
- IOReport permission probe (CPU Stats / GPU Stats / Energy Model / PMP) — expected blocked in sandbox
- IORegistry probe for `AppleT8120CLPC`, `AppleT8120PMGR`, `ApplePMGR`, `ApplePMP`, `ApplePMPThermal`

Planned (phase 2, after probing): CPU/GPU frequency + residency + power via IOReport (or kernel),
CLPC limiter state, DVFS table dump, guarded CLPC tunable write attempts.

Build: GitHub Actions `build-perfscope` (xcode-27 runner), unsigned IPA artifact.
