"""Test for JMP with PUSH return address recognition (issue #5747).

Tests that the decompiler recognizes PUSH+JMP patterns as call recoveries,
equivalent to a CALL instruction with the pushed value as the return address.
"""
import sys
sys.path.insert(0, "/var/lib/alan-portfolio/workspaces/alan/cobalt-hub-145/backend")

from main import detect_jmp_call_recovery, resolve_jmp_call_recovery
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_MODE_64


def test_push_jmp_32bit_recognition():
    """Test PUSH+JMP recognition in 32-bit mode."""
    # PUSH 0x1bc2 / JMP rel32 (target = 0x118a)
    test_bytes = bytes([
        0x68, 0xc2, 0x1b, 0x00, 0x00,  # PUSH 0x1bc2
        0xe9, 0x80, 0x01, 0x00, 0x00   # JMP rel32 to 0x118a
    ])
    
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    instructions = list(md.disasm(test_bytes, 0x1000))
    
    assert len(instructions) == 2, f"Expected 2 instructions, got {len(instructions)}"
    
    # Detect recoveries
    recoveries = detect_jmp_call_recovery(instructions)
    assert len(recoveries) == 1, f"Expected 1 recovery, got {len(recoveries)}"
    
    rec = recoveries[0]
    # Verify push value is recognized
    assert rec['push_address'] == 0x1bc2, f"Expected push_address 0x1bc2, got 0x{rec['push_address']:x}"
    # Verify jmp target is recognized
    assert rec['jmp_target'] == 0x118a, f"Expected jmp_target 0x118a, got 0x{rec['jmp_target']:x}"
    
    # Resolve for both instructions
    for insn in instructions:
        result = resolve_jmp_call_recovery(insn, recoveries)
        assert result is not None, f"Expected resolution for 0x{insn.address:x}, got None"
        assert "PUSH 0x1bc2" in result, f"Expected 'PUSH 0x1bc2' in result, got: {result}"
        assert "JMP 0x118a" in result, f"Expected 'JMP 0x118a' in result, got: {result}"
    
    print("PASS: test_push_jmp_32bit_recognition")


def test_push_jmp_64bit_recognition():
    """Test PUSH+JMP recognition in 64-bit mode."""
    # PUSH 0x1bc2 / JMP rel32 (target = 0x118a)
    test_bytes = bytes([
        0x68, 0xc2, 0x1b, 0x00, 0x00,  # PUSH 0x1bc2
        0xe9, 0x80, 0x01, 0x00, 0x00   # JMP rel32 to 0x118a
    ])
    
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    instructions = list(md.disasm(test_bytes, 0x1000))
    
    assert len(instructions) == 2, f"Expected 2 instructions, got {len(instructions)}"
    
    # Detect recoveries
    recoveries = detect_jmp_call_recovery(instructions)
    assert len(recoveries) == 1, f"Expected 1 recovery, got {len(recoveries)}"
    
    rec = recoveries[0]
    assert rec['push_address'] == 0x1bc2, f"Expected push_address 0x1bc2, got 0x{rec['push_address']:x}"
    assert rec['jmp_target'] == 0x118a, f"Expected jmp_target 0x118a, got 0x{rec['jmp_target']:x}"
    
    # Resolve for both instructions
    for insn in instructions:
        result = resolve_jmp_call_recovery(insn, recoveries)
        assert result is not None, f"Expected resolution for 0x{insn.address:x}, got None"
        assert "PUSH 0x1bc2" in result, f"Expected 'PUSH 0x1bc2' in result, got: {result}"
        assert "JMP 0x118a" in result, f"Expected 'JMP 0x118a' in result, got: {result}"
    
    print("PASS: test_push_jmp_64bit_recognition")


def test_no_false_positives():
    """Test that normal PUSH or JMP alone don't trigger recovery."""
    # Just a PUSH alone
    test_bytes_push = bytes([0x68, 0x12, 0x34, 0x56, 0x78])
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    instructions = list(md.disasm(test_bytes_push, 0x1000))
    assert len(instructions) == 1
    recoveries = detect_jmp_call_recovery(instructions)
    assert len(recoveries) == 0, "PUSH alone should not trigger recovery"
    
    # Just a JMP alone
    test_bytes_jmp = bytes([0xe9, 0x80, 0x01, 0x00, 0x00])
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    instructions = list(md.disasm(test_bytes_jmp, 0x1000))
    assert len(instructions) == 1
    recoveries = detect_jmp_call_recovery(instructions)
    assert len(recoveries) == 0, "JMP alone should not trigger recovery"
    
    print("PASS: test_no_false_positives")


if __name__ == "__main__":
    test_push_jmp_32bit_recognition()
    test_push_jmp_64bit_recognition()
    test_no_false_positives()
    print("\nAll tests passed!")
