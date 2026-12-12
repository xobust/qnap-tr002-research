# SPDX-License-Identifier: GPL-2.0-or-later
# Provided WITHOUT ANY WARRANTY; see LICENSE.
"""Minimal 8051 disassembler: python3 dis8051.py FILE BASE START END"""
import sys

R = ["R%d" % i for i in range(8)]
SFR = {0x80: "P0", 0x81: "SP", 0x82: "DPL", 0x83: "DPH", 0x87: "PCON", 0x88: "TCON", 0x89: "TMOD", 0x90: "P1",
       0x98: "SCON", 0xA0: "P2", 0xA8: "IE", 0xB0: "P3", 0xB8: "IP", 0xD0: "PSW", 0xE0: "ACC", 0xF0: "B"}


def d(x):
    return SFR.get(x, f"{x:#04x}")


def bit(x):
    if x < 0x80:
        return f"{0x20 + x // 8:#04x}.{x % 8}"
    base = x & 0xF8
    return f"{SFR.get(base, hex(base))}.{x & 7}"


def ins(b, pc, base):
    o = b[pc]
    a = lambda k: b[pc + k]
    rel = lambda k, ln: (pc - base + ln + (a(k) - 256 if a(k) > 127 else a(k))) & 0xFFFF
    if o == 0x00: return 1, "NOP"
    if o & 0x1F == 0x01: return 2, f"AJMP {((pc - base + 2) & 0xF800) | ((o >> 5) << 8) | a(1):#06x}"
    if o & 0x1F == 0x11: return 2, f"ACALL {((pc - base + 2) & 0xF800) | ((o >> 5) << 8) | a(1):#06x}"
    t = {
        0x02: (3, lambda: f"LJMP {a(1) << 8 | a(2):#06x}"), 0x12: (3, lambda: f"LCALL {a(1) << 8 | a(2):#06x}"),
        0x22: (1, lambda: "RET"), 0x32: (1, lambda: "RETI"), 0x03: (1, lambda: "RR A"), 0x13: (1, lambda: "RRC A"),
        0x23: (1, lambda: "RL A"), 0x33: (1, lambda: "RLC A"), 0x04: (1, lambda: "INC A"), 0x14: (1, lambda: "DEC A"),
        0x05: (2, lambda: f"INC {d(a(1))}"), 0x15: (2, lambda: f"DEC {d(a(1))}"),
        0x06: (1, lambda: "INC @R0"), 0x07: (1, lambda: "INC @R1"), 0x16: (1, lambda: "DEC @R0"), 0x17: (1, lambda: "DEC @R1"),
        0x10: (3, lambda: f"JBC {bit(a(1))},{rel(2, 3):#06x}"), 0x20: (3, lambda: f"JB {bit(a(1))},{rel(2, 3):#06x}"),
        0x30: (3, lambda: f"JNB {bit(a(1))},{rel(2, 3):#06x}"), 0x40: (2, lambda: f"JC {rel(1, 2):#06x}"),
        0x50: (2, lambda: f"JNC {rel(1, 2):#06x}"), 0x60: (2, lambda: f"JZ {rel(1, 2):#06x}"),
        0x70: (2, lambda: f"JNZ {rel(1, 2):#06x}"), 0x80: (2, lambda: f"SJMP {rel(1, 2):#06x}"),
        0x73: (1, lambda: "JMP @A+DPTR"), 0x83: (1, lambda: "MOVC A,@A+PC"), 0x93: (1, lambda: "MOVC A,@A+DPTR"),
        0x74: (2, lambda: f"MOV A,#{a(1):#04x}"), 0x75: (3, lambda: f"MOV {d(a(1))},#{a(2):#04x}"),
        0x76: (2, lambda: f"MOV @R0,#{a(1):#04x}"), 0x77: (2, lambda: f"MOV @R1,#{a(1):#04x}"),
        0x85: (3, lambda: f"MOV {d(a(2))},{d(a(1))}"), 0x86: (2, lambda: f"MOV {d(a(1))},@R0"), 0x87: (2, lambda: f"MOV {d(a(1))},@R1"),
        0x90: (3, lambda: f"MOV DPTR,#{a(1) << 8 | a(2):#06x}"), 0x92: (2, lambda: f"MOV {bit(a(1))},C"),
        0xA2: (2, lambda: f"MOV C,{bit(a(1))}"), 0xA3: (1, lambda: "INC DPTR"), 0x84: (1, lambda: "DIV AB"), 0xA4: (1, lambda: "MUL AB"),
        0xA6: (2, lambda: f"MOV @R0,{d(a(1))}"), 0xA7: (2, lambda: f"MOV @R1,{d(a(1))}"),
        0xB2: (2, lambda: f"CPL {bit(a(1))}"), 0xB3: (1, lambda: "CPL C"), 0xC2: (2, lambda: f"CLR {bit(a(1))}"),
        0xC3: (1, lambda: "CLR C"), 0xD2: (2, lambda: f"SETB {bit(a(1))}"), 0xD3: (1, lambda: "SETB C"),
        0xB4: (3, lambda: f"CJNE A,#{a(1):#04x},{rel(2, 3):#06x}"), 0xB5: (3, lambda: f"CJNE A,{d(a(1))},{rel(2, 3):#06x}"),
        0xB6: (3, lambda: f"CJNE @R0,#{a(1):#04x},{rel(2, 3):#06x}"), 0xB7: (3, lambda: f"CJNE @R1,#{a(1):#04x},{rel(2, 3):#06x}"),
        0xC0: (2, lambda: f"PUSH {d(a(1))}"), 0xD0: (2, lambda: f"POP {d(a(1))}"), 0xC4: (1, lambda: "SWAP A"),
        0xC5: (2, lambda: f"XCH A,{d(a(1))}"), 0xC6: (1, lambda: "XCH A,@R0"), 0xC7: (1, lambda: "XCH A,@R1"),
        0xD4: (1, lambda: "DA A"), 0xD5: (3, lambda: f"DJNZ {d(a(1))},{rel(2, 3):#06x}"), 0xD6: (1, lambda: "XCHD A,@R0"),
        0xD7: (1, lambda: "XCHD A,@R1"), 0xE0: (1, lambda: "MOVX A,@DPTR"), 0xE2: (1, lambda: "MOVX A,@R0"),
        0xE3: (1, lambda: "MOVX A,@R1"), 0xE4: (1, lambda: "CLR A"), 0xE5: (2, lambda: f"MOV A,{d(a(1))}"),
        0xE6: (1, lambda: "MOV A,@R0"), 0xE7: (1, lambda: "MOV A,@R1"), 0xF0: (1, lambda: "MOVX @DPTR,A"),
        0xF2: (1, lambda: "MOVX @R0,A"), 0xF3: (1, lambda: "MOVX @R1,A"), 0xF4: (1, lambda: "CPL A"),
        0xF5: (2, lambda: f"MOV {d(a(1))},A"), 0xF6: (1, lambda: "MOV @R0,A"), 0xF7: (1, lambda: "MOV @R1,A"),
        0x24: (2, lambda: f"ADD A,#{a(1):#04x}"), 0x25: (2, lambda: f"ADD A,{d(a(1))}"), 0x34: (2, lambda: f"ADDC A,#{a(1):#04x}"),
        0x35: (2, lambda: f"ADDC A,{d(a(1))}"), 0x94: (2, lambda: f"SUBB A,#{a(1):#04x}"), 0x95: (2, lambda: f"SUBB A,{d(a(1))}"),
        0x44: (2, lambda: f"ORL A,#{a(1):#04x}"), 0x45: (2, lambda: f"ORL A,{d(a(1))}"), 0x54: (2, lambda: f"ANL A,#{a(1):#04x}"),
        0x55: (2, lambda: f"ANL A,{d(a(1))}"), 0x64: (2, lambda: f"XRL A,#{a(1):#04x}"), 0x65: (2, lambda: f"XRL A,{d(a(1))}"),
        0x42: (2, lambda: f"ORL {d(a(1))},A"), 0x43: (3, lambda: f"ORL {d(a(1))},#{a(2):#04x}"),
        0x52: (2, lambda: f"ANL {d(a(1))},A"), 0x53: (3, lambda: f"ANL {d(a(1))},#{a(2):#04x}"),
        0x62: (2, lambda: f"XRL {d(a(1))},A"), 0x63: (3, lambda: f"XRL {d(a(1))},#{a(2):#04x}"),
        0x72: (2, lambda: f"ORL C,{bit(a(1))}"), 0x82: (2, lambda: f"ANL C,{bit(a(1))}"),
        0xA0: (2, lambda: f"ORL C,/{bit(a(1))}"), 0xB0: (2, lambda: f"ANL C,/{bit(a(1))}"),
        0x26: (1, lambda: "ADD A,@R0"), 0x27: (1, lambda: "ADD A,@R1"), 0x96: (1, lambda: "SUBB A,@R0"),
        0x97: (1, lambda: "SUBB A,@R1"), 0x46: (1, lambda: "ORL A,@R0"), 0x56: (1, lambda: "ANL A,@R0"),
        0x66: (1, lambda: "XRL A,@R0"), 0x36: (1, lambda: "ADDC A,@R0"), 0x37: (1, lambda: "ADDC A,@R1"),
        0xA5: (1, lambda: "DB 0xA5"),
    }
    if o in t:
        n, f = t[o]
        return n, f()
    lo = o & 0x0F
    hi = o & 0xF0
    if lo >= 8:
        r = R[lo - 8]
        m = {0x00: (1, f"INC {r}"), 0x10: (1, f"DEC {r}"), 0x20: (1, f"ADD A,{r}"), 0x30: (1, f"ADDC A,{r}"),
             0x40: (1, f"ORL A,{r}"), 0x50: (1, f"ANL A,{r}"), 0x60: (1, f"XRL A,{r}"),
             0x70: (2, f"MOV {r},#{a(1):#04x}"), 0x80: (2, f"MOV {d(a(1))},{r}"), 0x90: (1, f"SUBB A,{r}"),
             0xA0: (2, f"MOV {r},{d(a(1))}"), 0xB0: (3, f"CJNE {r},#{a(1):#04x},{rel(2, 3):#06x}"),
             0xC0: (1, f"XCH A,{r}"), 0xD0: (2, f"DJNZ {r},{rel(1, 2):#06x}"), 0xE0: (1, f"MOV A,{r}"),
             0xF0: (1, f"MOV {r},A")}
        if hi in m:
            return m[hi]
    return 1, f"DB {o:#04x}"


def disasm(b, base, start, end):
    pc = start + base
    out = []
    while pc < end + base:
        n, s = ins(b, pc, base)
        out.append((pc - base, b[pc:pc + n].hex(), s))
        pc += n
    return out


if __name__ == "__main__":
    f, base, start, end = sys.argv[1], int(sys.argv[2], 0), int(sys.argv[3], 0), int(sys.argv[4], 0)
    b = open(f, "rb").read()
    for addr, hx, s in disasm(b, base, start, end):
        print(f"{addr:04x}: {hx:<8} {s}")
