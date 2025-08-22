# REloaded — TryHackMe (Phase 1)

## Analysis Playbook (Tasks 0–5) — **No Solutions Revealed**

This document intentionally **omits final flags/answers**. It provides reproducible methods and code snippets you can run against the provided binaries to derive the results yourself. The style is concise, technical, and suitable for peer review.

> Artifacts (as referenced below):
>
> * `Level-0_1610287551028.exe`
> * `Level-1_1610287698659.exe`
> * `Level-2_1610288072323.exe`
> * `Level-3_1610295976945.exe`
> * `Level-4_1610450489985.exe`

---

## Common Helpers

The following Python helpers are used across tasks for static extraction.

```python
# helpers.py — shared utilities (Python 3)
import re, struct

def iter_strings(buf, min_len=4):
    s=[]
    for b in buf:
        if 32 <= b < 127: s.append(chr(b))
        else:
            if len(s) >= min_len: yield "".join(s)
            s=[]
    if len(s) >= min_len: yield "".join(s)

# UTF-16LE wide strings

def iter_wide_strings(buf, min_chars=4):
    out=[]; i=0; n=len(buf)
    while i+1 < n:
        b1, b2 = buf[i], buf[i+1]
        if b2 == 0 and 32 <= b1 < 127:
            out.append(chr(b1)); i += 2
        else:
            if len(out) >= min_chars: yield "".join(out)
            out=[]; i += 1
    if len(out) >= min_chars: yield "".join(out)

# Minimal PE section map → file_off ↔ VA

def parse_sections(buf):
    e_lfanew = struct.unpack_from('<I', buf, 0x3C)[0]
    assert buf[e_lfanew:e_lfanew+4] == b'PE��'
    coff = e_lfanew + 4
    nsec = struct.unpack_from('<H', buf, coff+2)[0]
    optsz= struct.unpack_from('<H', buf, coff+16)[0]
    s_off = coff + 20 + optsz
    secs=[]
    for i in range(nsec):
        off = s_off + 40*i
        name = buf[off:off+8].split(b'�',1)[0].decode('ascii','ignore')
        vsize, vaddr, rsize, rptr = struct.unpack_from('<IIII', buf, off+8)
        secs.append({'name':name,'vsize':vsize,'vaddr':vaddr,'rsize':rsize,'rptr':rptr})
    return secs

def file_to_va(file_off, secs):
    for s in secs:
        if s['rptr'] <= file_off < s['rptr'] + s['rsize']:
            return s['vaddr'] + (file_off - s['rptr'])
    return None
```

---

## Task 0 — Level‑0 (patterned flag discovery)

**Mask:** `*********_**_****`

### Methodology

1. **String enumeration (ASCII + UTF‑16LE)** and **mask matching**.
2. Confirm candidate(s) by verifying presence in `.rdata` or reconstruction in `.text`.

### Repro Steps

```python
# level0_find.py
import re
p = r"[A-Za-z0-9]{9}_[A-Za-z0-9]{2}_[A-Za-z0-9]{4}"
with open('Level-0_1610287551028.exe','rb') as f:
    data = f.read()
from helpers import iter_strings, iter_wide_strings
cands = set()
for s in iter_strings(data,4):
    for m in re.finditer(p, s): cands.add(m.group(0))
for s in iter_wide_strings(data,4):
    for m in re.finditer(p, s): cands.add(m.group(0))
print("Candidates (Level‑0):")
for c in sorted(cands):
    print(c)
```

> The correct flag matches the mask exactly (9+2+4 with underscores).

---

## Task 1 — Level‑1 (4‑character gate: immediate compare)

**Mask:** `****` (digits allowed)

### Methodology

Two orthogonal paths:

**A) Anchor by success string → xref → immediate compare**

* Locate a distinctive success string in `.rdata` (e.g., *“Thats ur lucky number !!!”*).
* Map it to VA and find references from `.text`.
* Inspect surrounding code; identify `cmp reg, imm32` controlling the success branch. Convert the immediate to decimal if needed.

```python
# level1_anchor_xref.py
import struct
from helpers import parse_sections, file_to_va, iter_strings
fn='Level-1_1610287698659.exe'
data=open(fn,'rb').read()
secs=parse_sections(data)
SUCCESS=b'Thats ur lucky number !!!�'
off=data.find(SUCCESS)
va=file_to_va(off, secs)
text=next(s for s in secs if s['name']=='.text')
t=data[text['rptr']:text['rptr']+text['rsize']]
needle=(va).to_bytes(4,'little')
pos=[]; i=0
while True:
    j=t.find(needle,i)
    if j==-1: break
    pos.append(j); i=j+1
print('Success string VA:', hex(va))
print('Refs in .text at offsets:', [hex(p) for p in pos])
# Manually inspect in a debugger/disassembler at these refs to find the nearby cmp immediate.
```

**B) Pattern‑scan for `cmp al, imm8` chains**

* Short toys often do per‑character checks: `cmp al, 'X'; je/jne ...` repeated four times.
* Extract the immediate bytes for the 4‑char token.

```python
# level1_cmp_chain.py
import struct
from helpers import parse_sections
fn='Level-1_1610287698659.exe'
D=open(fn,'rb').read(); S=parse_sections(D)
T=[s for s in S if s['name']=='.text'][0]
text=D[T['rptr']:T['rptr']+T['rsize']]
seqs=[]; i=0
while i < len(text)-16:
    if text[i]==0x3C and 32<=text[i+1]<127:  # cmp al, imm8
        pos=i; chars=[]; ok=True
        for k in range(4):
            if not(text[pos]==0x3C and 32<=text[pos+1]<127): ok=False; break
            chars.append(chr(text[pos+1]))
            # seek a conditional jump  (74/75 or 0F 84/85)
            found=False
            for j in range(1,16):
                b=text[pos+j]
                if b in (0x74,0x75): pos += j+2; found=True; break
                if b==0x0F and text[pos+j+1] in (0x84,0x85): pos += j+6; found=True; break
            if not found and k<3: ok=False; break
        if ok: seqs.append((i, ''.join(chars))); i=pos
        else: i+=1
    else: i+=1
print('Candidate 4‑char sequences:', [s for _,s in seqs])
```

> The immediate **integer** compare path (A) yields four digits; the **character** chain path (B) yields a clear 4‑char token if present.

---

## Task 2 — Level‑2 (bypass authentication by branch flip)

**Flag mask:** `**_**_***_***_*****`

### Methodology

1. Identify the auth check’s **boolean** return (e.g., `test eax, eax`).
2. Observe the following **conditional jump** into failure vs success.
3. **Patch the control transfer** so execution falls through the success path.

> Do **not** hardcode the mnemonic here; verify which branch consumes the failure case in your build.

#### Static scan for likely patch sites

```python
# level2_patch_sites.py
from helpers import parse_sections
D=open('Level-2_1610288072323.exe','rb').read(); S=parse_sections(D)
T=[s for s in S if s['name']=='.text'][0]
text=D[T['rptr']:T['rptr']+T['rsize']]
sites=[]
for i in range(len(text)-3):
    if text[i]==0x85 and text[i+1]==0xC0 and text[i+2] in (0x74,0x75):  # test eax,eax; j? short
        sites.append(i)
print('test/jump sites:', [hex(x) for x in sites[:10]], '... total', len(sites))
```

#### Debugger (x64dbg) checklist

1. Break before the conditional jump.
2. Exercise **wrong** input → observe which branch is taken.
3. Flip the branch (e.g., `J?` ↔ inverse) or NOP it; continue; program prints the flag.

> Extract the printed token using `stdout` capture or by inspecting the buffer passed to `printf`.

---

## Task 3 — Level‑3 (recover master password assembled on the stack)

**Mask:** 9 printable characters (no fixed mask provided here).

### Methodology

1. Locate code that **writes bytes/dwords** into a stack local (e.g., `C6 45 xx imm8` or `C7 45 xx imm32`).
2. Reconstruct the string in ascending **displacement** order.

```python
# level3_stack_recon.py
from helpers import parse_sections
D=open('Level-3_1610295976945.exe','rb').read(); S=parse_sections(D)
T=[s for s in S if s['name']=='.text'][0]
text=D[T['rptr']:T['rptr']+T['rsize']]
# Capture dword stores → 4 chars each (LE)
chunks=[]
for i in range(len(text)-7):
    if text[i]==0xC7 and 0x40<=text[i+1]<=0x47:
        disp=text[i+2]; imm=text[i+3:i+7]
        if all(32<=b<127 for b in imm):
            chunks.append((disp, imm))
# Reassemble in order
buf=b''.join(imm for disp,imm in sorted(chunks, key=lambda x: x[0]))
print('Reconstructed (raw):', buf)
print('As text:', ''.join(chr(b) for b in buf))
```

> If bytes are written individually (`C6 45 xx imm8`), group by displacement and sort before joining.

---

## Task 4 — Level‑4 (custom decryptor → 5‑word English phrase)

**Mask:** `**** ****** *** * *******`

**Hint parsing:** “In the name of the agent and his middle number you will find the key.”
→ Derive candidate keys from the **agent’s name** and the **central digit** of the code (e.g., *7*). Try variations: case, concatenations, and worded forms.

### Methodology A — Static cryptanalysis by crib & mask

1. Extract candidate **ciphertexts** (ASCII or encoded) from `.rdata` / `.text` with `strings`.
2. Attempt a **repeating‑key XOR** against candidate keys; search the plaintext for the exact **5‑word mask**.

```python
# level4_xor_mask_search.py
import re
from helpers import iter_strings
MASK = re.compile(rb"[A-Za-z]{4} [A-Za-z]{6} [A-Za-z]{3} [A-Za-z] [A-Za-z]{7}")
DATA=open('Level-4_1610450489985.exe','rb').read()
# Gather ASCII blobs that could be ciphertext
chunks=[s.encode('ascii') for s in iter_strings(DATA, 12)]
keys=[b'agent7', b'Agent7', b'AGENT7', b'agentSeven', b'AgentSeven', b'AGENTSEVEN']
for k in keys:
    for blob in chunks:
        dec=bytes(b ^ k[i%len(k)] for i,b in enumerate(blob))
        m=MASK.search(dec)
        if m:
            print('Key:', k, '
Phrase:', m.group(0).decode())
            raise SystemExit
print('No match in basic pass — consider dynamic inspection or broaden key generation.')
```

### Methodology B — Dynamic capture

1. Break **after** the decrypt routine returns but **before** printing (set BP on `printf` and step back).
2. Inspect the plaintext buffer in memory/registers; copy the 5‑word phrase.

> If the algorithm is not XOR (e.g., Caesar/Vigenère/affine on letters only), adapt the loop in Python and reuse the same mask scan.

---

## Validation Checklist (per task)

* **T0**: Candidate matches mask exactly (positions/lengths correct). Confirm via `.rdata` reference.
* **T1**: The **immediate value** or **4‑char chain** sits adjacent to a conditional branch to success. Convert bases carefully (hex ↔ decimal).
* **T2**: Branch inversion demonstrably flips failure → success without crashing (patch only that site).
* **T3**: Stack/locals reconstruction yields a contiguous printable token; off‑by‑one displacements are common pitfalls.
* **T4**: The plaintext satisfies the **5‑word mask**; key derivation aligns with the hint; avoid over‑fitting by verifying with a second run.

---
