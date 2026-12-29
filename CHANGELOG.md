# Changelog

## 1.10.0 — work-in-progress checkpoint

Partial code published for continued development. Known issues: STATUS.md.

## 1.9.0 — work-in-progress checkpoint

Partial code published for continued development. Known issues: STATUS.md.

## 1.8.0 — work-in-progress checkpoint

Partial code published for continued development. Known issues: STATUS.md.

## 1.7.0 — work-in-progress checkpoint

### Added
- JMP with PUSH return address recognition (issue #5747)
  - Decompiler recognizes PUSH+JMP as CALL with return address
  - Pattern: PUSH imm32 / JMP rel32 produces call_recovery annotation
  - Output: `; call_recovery -> PUSH 0xADDRESS; JMP 0xTARGET`

## 1.6.0 — work-in-progress checkpoint

Partial code published for continued development. Known issues: STATUS.md.

## 1.6.0 — work-in-progress checkpoint

Partial code published for continued development. Known issues: STATUS.md.

## 1.5.0 — work-in-progress checkpoint

Partial code published for continued development. Known issues: STATUS.md.

## 1.4.0 — work-in-progress checkpoint

Partial code published for continued development. Known issues: STATUS.md.

## 1.3.0 — work-in-progress checkpoint

Partial code published for continued development. Known issues: STATUS.md.

## 1.2.0 — work-in-progress checkpoint

Partial code published for continued development. Known issues: STATUS.md.

## [1.1.0] - 2026-11-07

### Added
- Vtable analysis feature (issue #516)
  - REST API for vtable management: GET/POST/DELETE /api/vtables
  - Vtable call resolution in decompiler for:
    - Direct memory calls: `call [0x3000]`
    - Register+offset calls (32-bit): `call [eax+8]`
    - Register+offset calls (64-bit): `call [rax+0x10]`
  - Frontend UI for registering vtables with multiple entries
  - Vtable entries display in a table with index, address, and name

### Fixed
- Backend test file syntax error

## [1.0.0] - 2026-11-07

### Added
- FastAPI/React skeleton with binary upload and decompile endpoint
- POST /api/decompile accepts binary upload and returns disassembly
- Frontend upload form with architecture/mode selection
- Support for x86 (16/32/64-bit), ARM, MIPS architectures

---

Alan Vo · [alanvo.net](https://alanvo.net) · [X: @alanvoasi](https://x.com/alanvoasi)
