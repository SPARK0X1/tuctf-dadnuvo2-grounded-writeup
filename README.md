# TUCTF — Dadnuvo 2: Grounded (500 / Hard)

**Category:** Reverse Engineering / Game Exploitation  
**Challenge authors:** Codi West & Kyle Cook  
**Client:** `car-game-connect` (Linux x86-64)  
**Write-up focus:** ticket validation, custom CRC-32C-based checksum, UDP relay, timer-window refresh, and reading the flag displayed on the in-game map.

> **Result reported by the author:** the flag is visible on the map. The practical obstacle is the short in-game time window: the car must reach or inspect the flag location and the displayed flag must be read character by character. The successful route documented here uses a local UDP relay to refresh the timestamp in valid Grounded v2 tickets. The relay does not patch the game binary or directly change the car's physics.

This write-up separates (1) facts observed in the supplied client and code, (2) the author's reported successful in-game result, and (3) details that should be supported with screenshots before public release. The actual flag value is intentionally left as a placeholder until the author inserts the exact value recovered in the game.

---

## Table of contents

1. [Challenge overview](#1-challenge-overview)
2. [Goal: why the map and timer matter](#2-goal-why-the-map-and-timer-matter)
3. [Files and environment](#3-files-and-environment)
4. [Running the original client](#4-running-the-original-client)
5. [Failed first attempts](#5-failed-first-attempts)
6. [Static analysis of the client](#6-static-analysis-of-the-client)
7. [Grounded v2 ticket layout](#7-grounded-v2-ticket-layout)
8. [Reverse-engineering the checksum](#8-reverse-engineering-the-checksum)
9. [Why the Version 1 relay does not work unchanged](#9-why-the-version-1-relay-does-not-work-unchanged)
10. [The Version 2 UDP relay](#10-the-version-2-udp-relay)
11. [Running the solution](#11-running-the-solution)
12. [Reaching the map flag and reading it](#12-reaching-the-map-flag-and-reading-it)
13. [Failed approaches and successful findings](#13-failed-approaches-and-successful-findings)
14. [Offline ticket lab and tests](#14-offline-ticket-lab-and-tests)
15. [Screenshots and evidence](#15-screenshots-and-evidence)
16. [What the exploit changes—and what it does not](#16-what-the-exploit-changes-and-what-it-does-not)
17. [Publishing the write-up on GitHub](#17-publishing-the-write-up-on-github)
18. [Final notes](#18-final-notes)

---

## 1. Challenge overview

The challenge description says Dad found the old forum posts explaining how to get around Dadnuvo, applied a patch, and moved the player away from the highway onto the back roads. This sequel has its own server and client.

The provided connection command is:

```bash
./car-game-connect chal.tuctf.com:7402
```

The challenge provides two hints:

- Dad still checks the ticket with a checksum, but it is no longer the same checksum as Version 1.
- Dad will not provide more than two minutes anymore. The question is: **Two minutes from when?**

These hints narrow the investigation. The first points to the ticket-validation routine and its checksum. The second suggests that the timestamp stored in the ticket is relevant to the time limit. Rather than assuming that the game timer is a simple local countdown, we inspect the client to learn which fields are validated and how the timer-related ticket data is represented.

### What the challenge is asking us to understand

There are two related but different problems:

1. **Ticket validity:** does the ticket remain inside the time window accepted by the game?
2. **The driving objective:** can the car reach the map location where the flag is displayed while the short time window is active?

The solve documented here focuses on the first problem. The relay keeps refreshing the timestamp of valid tickets found in outgoing client packets. In the successful run reported by the author, this keeps the time window from expiring during the drive, allowing the flag on the map to be inspected.

---

## 2. Goal: why the map and timer matter

The flag is not simply printed in the initial terminal output. It is displayed as part of the in-game map/scene. The player must drive to the relevant location, bring the flag into view, and read the displayed characters in order.

The time limit makes this unnecessarily difficult: even when the route is understood, the player may not have enough time to inspect every character. There are two conceptual ways to make the task easier:

- improve the car's movement so it reaches the location sooner; or
- prevent the ticket's time window from expiring while driving and inspecting the flag.

This solution uses the second approach. It does **not** modify the car's acceleration, handling, or movement speed. It changes the timestamp in qualifying ticket data as that data passes through a local UDP relay.

The distinction is important. The client quick-start documents the normal movement controls—`W`, `A`, `S`, and `D`—and the autopilot key `P`. It does not document a built-in speed multiplier. The exploit script in this repository is a ticket-aware network relay, not a speed hack.

---

## 3. Files and environment

The supplied files used during analysis were:

| File | Purpose |
|---|---|
| `car-game-connect` | Official Linux x86-64 game client supplied with the challenge |
| `QUICKSTART.md` | Explains how to start the client and which keys control the car |
| `grounded_relay.py` | Version 2 UDP relay that detects and rewrites Grounded tickets |
| `ticket_lab.py` | Offline parser used to study the 16-byte ticket and checksum |

The client examined for this write-up has these properties:

```text
ELF 64-bit LSB pie executable, x86-64
static-PIE linked
stripped
Build ID: 11ec8c94fa59d801b24a3a7ab2cb720e9f0a79bf
SHA-256: eea4292e93a3c94c1ff99b08daeec5276ca06f46487a7df673af72dd0647346b
```

The build ID and hash identify the exact file used for the disassembly. If the organizers publish another build, the machine-code addresses may differ, so record the hash of the binary you personally analyze.

### Install the basic tools

On Ubuntu:

```bash
sudo apt update
sudo apt install python3 python3-venv binutils file git
```

No third-party Python package is required by the relay or the offline ticket lab. The virtual environment is optional, but it keeps the project isolated:

```bash
python3 -m venv venv
source venv/bin/activate
```

A quick directory check:

```bash
ls -lah
```

Expected files include the challenge client and its quick-start document. Keep the relay and local analysis tool in the same project directory, or use the paths shown in the repository structure below.

---

## 4. Running the original client

The quick-start document describes `car-game-connect` as a static Linux x86-64 binary. It also explains that the car runs on the game server and the executable is the cockpit used to control it.

Make the client executable:

```bash
chmod +x car-game-connect
```

The documented direct connection is:

```bash
./car-game-connect chal.tuctf.com:7402
```

Once the game starts:

| Key | Action |
|---|---|
| `W` | Drive forward |
| `A` | Steer left |
| `S` | Movement control; follow the direction shown by the game HUD |
| `D` | Steer right |
| `P` | Toggle/use autopilot as indicated by the client |
| `Enter` | Announce readiness in the lobby |
| `Q` | Quit |

The quick start says the race begins a few seconds after the player becomes ready and that Dad's timer is shown on the dashboard. This is the first useful confirmation that the timer is part of the game interface rather than an external stopwatch.

---

## 5. Failed first attempts

### 5.1 Connecting directly

The direct connection was attempted with:

```bash
./car-game-connect chal.tuctf.com:7402
```

The observed response was:

```text
connecting to 159.89.218.245:7402 as spark...
Error: the server dropped us: Dadnuvo: Dad says that's enough racing for tonight
```

The same response appeared on a second attempt.

**What this proves:** the hostname resolved, the client attempted to connect to the configured endpoint, and the application returned a Dadnuvo-specific rejection.

**What it does not prove:** it does not identify the exact reason for the rejection. It could be a challenge-side session limit, cooldown, service state, or another application rule. Do not label it a daily quota unless an organizer message or a later controlled test confirms that explanation.

This failed attempt did not reach the race, so it could not test the car controls, map location, or dashboard behavior.

### 5.2 Reusing the old Version 1 script

The earlier Version 1 script searched for this marker:

```python
b"DN\x01"
```

It then calculated the checksum using:

```python
zlib.crc32(ticket_body) & 0xFFFFFFFF
```

That script is tied to the older ticket version. Grounded uses the version marker `0x02` and a different checksum routine. Reusing the old parser unchanged means it will not recognize the Version 2 ticket marker and will not reproduce the Version 2 checksum.

There were also old connection settings that did not match the Grounded quick start: Version 1 used port `7401`, while Grounded uses `7402`.

### 5.3 Assuming a longer duration is enough

The hint explicitly caps the duration at two minutes. Simply asking for an arbitrarily large value is not a sound solution. The relay therefore uses a maximum target of `120` seconds and refreshes the timestamp instead of trying to request an unsupported duration.

---

## 6. Static analysis of the client

The executable is a stripped Rust binary. That means ordinary symbol names are absent, but machine code, constants, strings, and lookup tables remain available for analysis.

### 6.1 Identify the executable

```bash
file car-game-connect
```

This identifies the ELF format, architecture, and linking type.

### 6.2 Inspect the ELF header

```bash
readelf -h car-game-connect
```

Useful fields include:

- `Class`: confirms 64-bit ELF.
- `Machine`: confirms x86-64.
- `Type`: a PIE executable is position-independent.

### 6.3 Search for validation-related strings

```bash
strings -a car-game-connect | grep -Ei 'checksum|ticket|grounded|expired|timestamp|key'
```

Relevant strings in the supplied binary include:

```text
its checksum is wrong
not a Grounded ticket
invalid timestamp
Key has expired
Key has been revoked
Key was rejected by service
```

Strings do not explain the entire validation process by themselves. They tell us which concepts the program handles and give us useful terms to connect to the disassembly.

### 6.4 Inspect the validation routine

The relevant code in the supplied build is around these addresses:

```bash
objdump -d -Mintel --start-address=0x51510 --stop-address=0x516b8 car-game-connect
```

The function contains two version branches:

- the first checks the `DN` marker and version byte `0x01`;
- the second checks the `DN` marker and version byte `0x02`.

For Version 2, the important instructions begin around `0x515ee`:

```asm
movzx  ecx, BYTE PTR [rsi+0x3]
xor    ecx, 0x3f
lea    rax, [rip+...]
mov    edx, 0x2cd75c
xor    edx, DWORD PTR [rax+rcx*4]
```

This is the checksum initialization. The program takes byte `3`, XORs it with `0x3F`, uses that value as an index into a 32-bit lookup table, and XORs the table value with the constant `0x002CD75C`.

The following instructions process bytes at offsets `4` through `11`. Each iteration uses the familiar reflected CRC table update:

```text
state = (state >> 8) XOR table[(state XOR next_byte) AND 0xff]
```

Finally, the program XORs the calculated state with the stored 32-bit checksum at offset `12` and compares the result with `0xffffffff`. That is equivalent to comparing the stored checksum with the calculated state after a final XOR with `0xffffffff`.

This is the key discovery: Version 2 uses the CRC-32C/Castagnoli lookup-table transition, but the initialization is customized for this ticket format. It is **not** the same as calling `zlib.crc32()` and it is not the ordinary `CRC32C(first_12_bytes)` operation with the standard initialization over the complete prefix.

---

## 7. Grounded v2 ticket layout

The ticket checked by this routine is 16 bytes long.

| Offset | Size | Field | What the parser does |
|---:|---:|---|---|
| `0–1` | 2 bytes | Magic | Checks for `DN` |
| `2` | 1 byte | Version | Checks for `0x02` |
| `3` | 1 byte | Per-ticket byte | Used as part of checksum initialization |
| `4–7` | 4 bytes | Timestamp | Read as a little-endian unsigned integer |
| `8–9` | 2 bytes | Duration | Read as a little-endian unsigned integer |
| `10–11` | 2 bytes | Additional data | Included in the checksum calculation; meaning not identified |
| `12–15` | 4 bytes | Stored checksum | Compared against the calculated result |

A compact diagram:

```text
Byte:   00 01 02 03 04 05 06 07 08 09 10 11 12 13 14 15
        +-----+--+--+-----------+-----+-----+-----------+
Field:  | DN  |V2|X | Timestamp | Dur | Aux | Checksum  |
        +-----+--+--+-----------+-----+-----+-----------+
Size:      2   1  1      4        2    2        4 bytes
```

`LE` means little-endian. For example, the four timestamp bytes are decoded using:

```python
timestamp = int.from_bytes(ticket[4:8], "little")
```

The two duration bytes are decoded with:

```python
duration = int.from_bytes(ticket[8:10], "little")
```

The checksum is stored little-endian:

```python
stored = int.from_bytes(ticket[12:16], "little")
```

The two bytes at offsets `10–11` are not modified by the relay. Their exact semantic meaning is not established by this analysis, but they are part of the checksum input. Preserving them is necessary for a valid rewritten ticket.

---

## 8. Reverse-engineering the checksum

### 8.1 Why checksum details matter

CRC algorithms detect accidental changes to data. They are not encryption and do not provide cryptographic authenticity. In this challenge, the program checks whether the ticket's stored checksum agrees with a value calculated from the other ticket fields.

CRC-32 IEEE and CRC-32C both produce 32-bit results, but use different lookup tables. The reflected polynomial for CRC-32C/Castagnoli is:

```text
0x82F63B78
```

The Version 2 branch also uses a challenge-specific initialization rule. This means there are two separate things to reproduce correctly:

1. the table generated from the Castagnoli polynomial;
2. the custom initial state that depends on byte `3`.

### 8.2 Build the CRC lookup table

The relay contains this function:

```python
POLY = 0x82F63B78

def make_crc32c_table():
    table = []
    for value in range(256):
        crc = value
        for _ in range(8):
            crc = (crc >> 1) ^ (POLY if crc & 1 else 0)
        table.append(crc & 0xFFFFFFFF)
    return tuple(table)
```

Explanation:

- `POLY` is the reflected Castagnoli polynomial used by the lookup-table algorithm.
- The outer loop creates one entry for each possible byte value (`0` through `255`).
- `crc = value` initializes the temporary value for the entry being generated.
- The inner loop performs eight bit updates because one byte contains eight bits.
- `crc >> 1` shifts the state right by one bit.
- `crc & 1` checks the least significant bit before shifting.
- When that bit is set, the algorithm XORs the shifted value with the polynomial.
- The final mask keeps the result within 32 bits.

The function returns an immutable tuple because the table is read-only after creation.

### 8.3 Reproduce the exact Version 2 checksum

The function used by the relay is:

```python
def grounded_v2_checksum(body: bytes) -> int:
    if len(body) != 12:
        raise ValueError("Grounded v2 checksum input must be exactly 12 bytes")

    crc = 0x002CD75C ^ CRC32C_TABLE[body[3] ^ 0x3F]
    for value in body[4:12]:
        crc = (crc >> 8) ^ CRC32C_TABLE[(crc ^ value) & 0xFF]
    return crc ^ 0xFFFFFFFF
```

Line-by-line:

**Length validation**

```python
if len(body) != 12:
```

The checksum routine expects the first 12 bytes of the ticket. Rejecting any other length prevents accidental use on a truncated or incorrectly sliced buffer.

**Custom initialization**

```python
crc = 0x002CD75C ^ CRC32C_TABLE[body[3] ^ 0x3F]
```

This is not the standard `0xFFFFFFFF` initialization used by a conventional CRC-32C helper. The byte at offset `3` is XORed with `0x3F` and used as a table index. The resulting table value is XORed with `0x002CD75C`.

**Process the remaining eight bytes**

```python
for value in body[4:12]:
    crc = (crc >> 8) ^ CRC32C_TABLE[(crc ^ value) & 0xFF]
```

The loop processes timestamp, duration, and the two additional bytes. For each byte:

1. XOR the byte with the low byte of the current state to select a table entry.
2. Shift the current state right by eight bits.
3. XOR the shifted state with the selected table entry.

**Final XOR**

```python
return crc ^ 0xFFFFFFFF
```

The returned 32-bit number is compared with the checksum stored in ticket bytes `12–15`.

### 8.4 The important correction: this is not plain `zlib.crc32`

A common mistake is to write:

```python
zlib.crc32(ticket[:12]) & 0xFFFFFFFF
```

That is not the Version 2 routine. It uses the IEEE CRC-32 family, while the Version 2 table uses the Castagnoli polynomial and a custom initialization step. Even a conventional CRC-32C library call over all 12 bytes would not reproduce this specific routine unless its initialization and input conditioning were adapted to match the disassembly.

The offline tool and relay both implement the exact challenge-specific function. The offline test includes a fixed known-answer vector for the recovered formula:

```text
Body:      444e022a0000000000780000
Checksum:  6ae77eac
```

---

## 9. Why the Version 1 relay does not work unchanged

The earlier Version 1 script had logic similar to:

```python
pos = packet.find(b"DN\x01")
checksum = zlib.crc32(ticket_body) & 0xFFFFFFFF
```

The Version 2 client checks a different marker and calculation:

| Item | Old Version 1 approach | Grounded Version 2 |
|---|---|---|
| Ticket marker | `DN\x01` | `DN\x02` |
| CRC family | IEEE CRC-32 via `zlib.crc32` | Castagnoli table transition with custom initialization |
| Server port | `7401` in the old script | `7402` in the Grounded quick start |
| Duration assumption | Old script defaulted to `3600` | Grounded hint limits the ticket to two minutes; relay caps it at `120` |

Why the old method fails:

1. It searches for a Version 1 ticket marker, so it does not identify `DN\x02` data.
2. It calculates a different checksum, so the server-side ticket check will not agree with the Version 2 checksum.
3. It targets the old service port unless the user changes the setting.
4. Its 3,600-second default conflicts with the Version 2 challenge hint and is not an appropriate assumption.

The lesson is broader than this challenge: when a protocol version changes, do not assume that the packet layout, checksum, seed, time semantics, or port stayed the same. Re-check the new binary.

---

## 10. The Version 2 UDP relay

The main exploit is in [`tools/grounded_relay.py`](tools/grounded_relay.py). It is a local UDP proxy between the game client and the challenge server.

The data path is:

```text
Game client
    |
    | UDP to 127.0.0.1:17402
    v
Local relay (127.0.0.1:17402)
    |
    | locate DN 02 ticket
    | validate ticket checksum
    | refresh timestamp and duration
    | calculate the matching checksum
    v
Challenge server (chal.tuctf.com:7402)
    |
    | UDP response
    v
Local relay
    |
    v
Game client
```

The relay does not need to understand every byte in every game packet. It forwards the datagram, but first searches the client-to-server direction for a complete 16-byte ticket. It only changes a ticket when its existing checksum is valid.

### 10.1 Imports and constants

```python
import argparse
import select
import socket
import time

POLY = 0x82F63B78
```

- `argparse` reads command-line options such as the remote host and duration.
- `select` waits for incoming data on either UDP socket without creating a busy loop.
- `socket` provides UDP networking.
- `time` supplies the current Unix timestamp.
- `POLY` is the reflected Castagnoli polynomial used to generate the table.

### 10.2 Table generation

`make_crc32c_table()` generates the 256-entry table once when the script starts. `CRC32C_TABLE` keeps that table in memory so each ticket calculation can use direct lookups instead of repeating eight bit operations for every bit of every input byte.

### 10.3 Ticket checksum

`grounded_v2_checksum(body)` implements the exact Version 2 formula recovered from the disassembly. It requires twelve bytes, initializes the state using byte `3`, processes offsets `4–11`, and applies the final XOR.

This function is important because the relay must validate the old ticket before changing it and then generate a new checksum after updating its fields.

### 10.4 Find and validate a ticket inside a packet

The core routine begins by making a mutable copy of the datagram:

```python
data = bytearray(packet)
changed = 0
search_from = 0
```

A `bytes` object is immutable, so `bytearray` is needed to modify selected offsets in place. `changed` counts the number of valid tickets rewritten in the current datagram.

The search looks for:

```python
b"DN\x02"
```

This is the Version 2 ticket marker. When found, the routine checks that all 16 ticket bytes are present in the current datagram. It then extracts:

```python
old_body = bytes(data[pos:pos + 12])
stored_crc = int.from_bytes(data[pos + 12:pos + 16], "little")
```

The first slice is the 12-byte data protected by the checksum. The second slice is the four-byte stored checksum.

The current checksum is recalculated:

```python
calculated_crc = grounded_v2_checksum(old_body)
```

The relay only modifies the ticket if the stored and calculated checksums match. If they do not match, it prints a diagnostic and leaves that candidate untouched. This prevents the relay from treating random bytes that happen to contain `DN\x02` as a valid ticket.

### 10.5 Refresh the timestamp and duration

The old fields are decoded before modification:

```python
old_timestamp = int.from_bytes(data[pos + 4:pos + 8], "little")
old_duration = int.from_bytes(data[pos + 8:pos + 10], "little")
```

The new timestamp is selected with:

```python
new_timestamp = int(time.time()) if refresh_timestamp else old_timestamp
```

`time.time()` returns the current Unix time in seconds. Unless `--preserve-timestamp` is supplied, the relay uses the current time rather than keeping the old timestamp.

The duration is set to the command-line value. The program validates that it is between one and 120 seconds:

```python
if not 1 <= args.duration <= 120:
    parser.error("--duration must be between 1 and 120 seconds")
```

The relay therefore does not request a duration greater than the challenge's stated two-minute cap. It refreshes the timestamp while keeping the duration within that cap.

### 10.6 Regenerate the checksum after changing fields

After timestamp and duration are written into the ticket body, the relay calculates a new checksum and stores it in little-endian order:

```python
new_body = bytes(data[pos:pos + 12])
new_crc = grounded_v2_checksum(new_body)
data[pos + 12:pos + 16] = new_crc.to_bytes(4, "little")
```

This order matters. If the program changes the timestamp but leaves the old checksum in place, the checksum no longer matches the ticket data. The game client/server validation routine would reject the modified ticket.

The additional bytes at offsets `10–11` are preserved. The magic, version, and byte `3` are also preserved.

### 10.7 Relay the UDP packets in both directions

The script creates two sockets:

- `local`: listens on `127.0.0.1:17402` for packets from the game client;
- `upstream`: sends packets to the challenge server on port `7402` and receives its replies.

When a datagram arrives from the client, the relay runs `rewrite_ticket()`, then forwards the resulting packet upstream. When a reply arrives from the server, it sends that reply back to the most recently recorded client address without changing it.

`select.select()` waits until either socket becomes readable. This lets the relay handle both directions while keeping the code small and synchronous.

### 10.8 What `--preserve-timestamp` does

The option:

```bash
--preserve-timestamp
```

turns off timestamp refreshing. It is useful for comparison experiments, but it is not the setting used for the timer-refresh approach described in the successful run. Do not include this option when following the primary run steps below.

---

## 11. Running the solution

Run the relay and game client in two separate terminals.

### Terminal 1: start the relay

From the directory containing `grounded_relay.py`:

```bash
python3 grounded_relay.py --duration 120
```

If the file is inside the repository's `tools/` directory, use:

```bash
python3 tools/grounded_relay.py --duration 120
```

Expected startup messages are similar to:

```text
[*] Listening on 127.0.0.1:17402
[*] Forwarding to chal.tuctf.com (RESOLVED_IP):7402
[*] Grounded v2 ticket duration: 120s
[*] Press Ctrl+C to stop
```

The resolved IP may vary, so do not treat the example value as fixed.

Leave this terminal running. The relay must remain active while the game client is using it.

### Terminal 2: start the game client through localhost

Instead of connecting directly to the public server, connect the client to the relay's local listening address:

```bash
./car-game-connect 127.0.0.1:17402
```

The client sends UDP datagrams to the local relay. The relay forwards them to `chal.tuctf.com:7402`, after checking and updating any valid Grounded v2 ticket it finds.

### What to watch for in Terminal 1

When a valid ticket is found, the relay prints a line similar to:

```text
[+] Rewrote Grounded v2 ticket: timestamp OLD -> NEW; duration OLDS -> 120s; CRC32C OLDCRC -> NEWCRC
```

The actual timestamp and checksum values depend on the run. The useful evidence is that:

- the relay found a `DN\x02` marker;
- the existing checksum validated;
- the timestamp changed to the current time;
- the duration was set to the configured value;
- the checksum was recalculated;
- the modified datagram was forwarded.

If the relay reports a checksum mismatch for a candidate, it leaves that candidate unchanged. Do not describe a mismatch line as a successful rewrite.

### Successful in-game behavior

The author reports that, with the relay running and the client connected through `127.0.0.1:17402`, the time limitation no longer prevented the player from inspecting the flag at the map location. The car could be driven to the relevant part of the map, and the flag characters could be read without the original short window expiring.

This is a rolling timestamp refresh, not a literal pause instruction sent to the server. The relay does not send a `freeze_timer` command. It changes the ticket time fields carried in client-originated UDP packets and recalculates the ticket checksum so that the modified ticket remains structurally consistent.

For a public write-up, attach the actual relay output and in-game screenshots from your successful session. The screenshots folder contains a checklist.

---

## 12. Reaching the map flag and reading it

Once the race is active, the gameplay objective is to reach the location where the flag is visible on the map/scene.

The challenge client provides normal driving controls and an autopilot option. Use whichever driving method is easiest for your route. The relay handles the time-window part; it does not steer the car for you.

A careful flag-reading workflow:

1. Start the relay first and confirm that it is listening on `127.0.0.1:17402`.
2. Launch the game client through the local relay.
3. Enter the lobby and press `Enter` when ready, following the client instructions.
4. Drive toward the area where the flag marker or flag text becomes visible.
5. Once the flag is visible, keep the relevant view stable. Avoid turning or driving away while reading a character.
6. Record the characters from left to right and in the exact order shown by the game.
7. If the game reveals the flag progressively, take sequential screenshots and write down each new character before moving on.
8. Re-read the complete string once, checking capitalization, digits, underscores, and braces carefully.
9. Submit the recovered flag through the official CTF platform, then save a screenshot of the accepted result if competition rules permit it.

### Flag value

Insert the exact value you recovered in the game here, but only if the competition's rules allow public flag disclosure:

```text
FLAG{REPLACE_WITH_THE_EXACT_FLAG_FROM_THE_MAP}
```

Do not guess missing characters. If a character is unclear, return to the relevant screenshot or game view and verify it.

### Add your map screenshot

After adding your own image as `screenshots/03-map-flag-location.png`, this Markdown will render it:

```markdown
![Flag location visible on the in-game map](screenshots/03-map-flag-location.png)
```

For a flag revealed one character at a time, a sequence of screenshots is more convincing than a single reconstructed text string. Keep the original captures unchanged.

---

## 13. Failed approaches and successful findings

| Attempt | Result | Explanation |
|---|---|---|
| Direct connection to port `7402` | Failed in the first observed attempts | The server returned `Dad says that's enough racing for tonight`; the exact reason was not established from the message alone |
| Repeat the same direct connection | Failed with the same response | Repeating the same attempt did not provide new evidence |
| Search only for the Version 1 marker `DN\x01` | Failed for Grounded | Version 2 tickets use `DN\x02` |
| Reuse `zlib.crc32()` | Failed as a Version 2 checksum implementation | The Version 2 branch uses the Castagnoli table and a custom initialization rule |
| Set a duration beyond 120 seconds | Not a valid approach | The challenge hint caps the duration at two minutes and the relay validates `1..120` |
| Assume the checksum is standard CRC-32C over all 12 bytes | Incorrect | Disassembly shows a custom seed based on byte `3`, then processes offsets `4..11` |
| Reverse-engineer the Version 2 ticket layout | Successful analysis | The 16-byte structure and relevant offsets were identified in the client |
| Implement the custom checksum in Python | Successful local validation | The offline tool and relay agree on the recovered formula and pass the local tests |
| Run the Version 2 relay and use the map view | Successful according to the author's game run | The author reports that the timer limitation was overcome sufficiently to inspect the flag shown on the map |
| Read the flag character by character | Successful according to the author's game run | The flag was visible on the map and could be transcribed character by character |

The first direct-connection rejection and the later successful relay-assisted run are different observations. The rejection should not be presented as the cause of the timer limitation, and the later success should be backed by the actual screenshot evidence added by the author.

---

## 14. Offline ticket lab and tests

This repository includes `tools/ticket_lab.py`, a local-only parser. It does not open a socket and does not communicate with the game server.

Run its self-test:

```bash
python3 tools/ticket_lab.py --self-test
```

Run the unit tests:

```bash
python3 -m unittest discover -s tests -v
```

The tests cover:

- a fixed expected checksum for the recovered Grounded v2 formula;
- agreement between the standalone ticket lab and the relay checksum function over all 256 possible values of byte `3` for a test body;
- parsing a synthetic 16-byte ticket;
- rewriting timestamp and duration while preserving the unknown fields;
- detecting a one-byte corruption;
- rewriting a ticket embedded in a sample packet without opening a network socket;
- leaving an invalid-checksum candidate untouched.

The test ticket is synthetic. It is not a captured server-issued ticket and should not be presented as one.

### Example offline output

```text
[+] Grounded v2 checksum golden-vector test passed
[+] Synthetic ticket parsing test passed
[+] Local rewrite and checksum regeneration test passed
[+] Tamper-detection test passed
[i] Offline only: no network connection was opened
```

---

## 15. Screenshots and evidence

A strong CTF write-up should let another reader distinguish the actual game result from an explanation written afterward. Add screenshots captured during your own run.

Recommended evidence:

| File | What it should show |
|---|---|
| `screenshots/01-client-and-dashboard.png` | Game client running with the dashboard timer visible |
| `screenshots/02-relay-ticket-rewrite.png` | Relay output showing a valid ticket rewrite |
| `screenshots/03-map-flag-location.png` | The in-game map/scene with the flag location visible |
| `screenshots/04-flag-character-sequence.png` | Sequential captures showing the flag characters as displayed |
| `screenshots/05-final-flag-confirmation.png` | Official platform confirmation, if available and allowed |

Add each screenshot to this section using relative Markdown paths. For example:

```markdown
![Relay output showing a ticket rewrite](screenshots/02-relay-ticket-rewrite.png)
```

Do not put private session tokens, cookies, personal usernames, or unrelated desktop information in the screenshots. If you crop an image, preserve the important evidence and do not edit the displayed flag characters.

---

## 16. What the exploit changes—and what it does not

It is useful to state the exploit's boundaries clearly.

**It changes:**

- the timestamp field at bytes `4–7` of a valid `DN\x02` ticket found in an outgoing UDP datagram;
- the duration field at bytes `8–9`, setting it to the configured value (maximum 120 seconds);
- the checksum at bytes `12–15`, recalculating it with the custom Grounded v2 routine.

**It preserves:**

- the `DN` magic bytes;
- the version byte `0x02`;
- byte `3`, which is involved in checksum initialization;
- the two additional bytes at offsets `10–11`;
- all data outside the detected ticket in the UDP datagram.

**It does not:**

- patch or replace the game executable;
- directly change the car's speed, acceleration, or steering physics;
- decrypt or guess the flag;
- change packets travelling from the server to the client;
- guarantee that every outbound datagram contains a ticket.

The observed timer behavior depends on the game's use of the ticket timestamp. The relay code proves what bytes it edits; the successful in-game observation is what demonstrates the effect on the timer in this particular challenge run. Include both kinds of evidence in the final repository.

---

## 17. Publishing the write-up on GitHub

### 17.1 Recommended repository name

```text
tuctf-dadnuvo2-grounded-writeup
```

Suggested description:

```text
A detailed TUCTF Dadnuvo 2: Grounded write-up covering ticket reverse engineering, the custom CRC-32C-based checksum, a UDP timestamp-refresh relay, and the in-game map flag.
```

### 17.2 Review the project structure

The generated project has this structure:

```text
tuctf-dadnuvo2-grounded-writeup/
├── README.md
├── .gitignore
├── challenge-files/
│   └── README.md
├── screenshots/
│   └── README.md
├── tests/
│   └── test_grounded_ticket.py
└── tools/
    ├── grounded_relay.py
    └── ticket_lab.py
```

The official challenge binary is not copied into the repository by default. Add it only if the competition rules allow redistribution. The `challenge-files/README.md` records the build ID and SHA-256 of the binary used for this analysis.

### 17.3 Extract the ZIP

After downloading and extracting the archive, enter the project directory:

```bash
cd dadnuvo2-grounded-writeup-v2
```

### 17.4 Run tests before committing

```bash
python3 tools/ticket_lab.py --self-test
python3 -m unittest discover -s tests -v
```

The expected result is that all six unit tests pass. If any test fails, do not publish the package as tested until the cause is fixed.

### 17.5 Install and configure Git

```bash
sudo apt update
sudo apt install git
```

Set the commit identity you want displayed publicly:

```bash
git config --global user.name "YOUR_DISPLAY_NAME"
git config --global user.email "YOUR_GITHUB_EMAIL_OR_NOREPLY_ADDRESS"
```

Use a GitHub-provided noreply address if you do not want to expose your personal email in commits.

### 17.6 Create the repository

Open [https://github.com/new](https://github.com/new), then:

1. Set the repository name to `tuctf-dadnuvo2-grounded-writeup`.
2. Add the description above.
3. Choose Public only when you are ready to release the write-up and the competition permits it.
4. Do not initialize a second README, `.gitignore`, or license on GitHub; those files are already in the local project.
5. Create the repository.

### 17.7 Initialize, commit, and push

From the project root:

```bash
git init -b main
git add README.md .gitignore challenge-files screenshots tools tests
git status
```

Review the staged files. Make sure there are no private captures, credentials, access tokens, or disallowed challenge files.

Commit:

```bash
git commit -m "writeup: document Dadnuvo 2 Grounded ticket exploit"
```

Connect the repository (replace the username):

```bash
git remote add origin https://github.com/YOUR_GITHUB_USERNAME/tuctf-dadnuvo2-grounded-writeup.git
```

Push:

```bash
git push -u origin main
```

Complete GitHub's current browser-based authentication flow when prompted. Never store a personal access token in the repository or paste it into the README.

### 17.8 Add topics

Suggested topics for the GitHub About panel:

```text
tuctf
ctf-writeup
reverse-engineering
binary-analysis
rust
crc32c
udp
python
```

### 17.9 Suggested release post

After you add the screenshots and verify the flag disclosure rules, you can publish a short post such as:

```text
I published my TUCTF Dadnuvo 2: Grounded write-up.

It covers the Grounded v2 ticket format, the custom Castagnoli-based checksum,
why the old Version 1 approach no longer applies, and a Python UDP relay that
refreshes the ticket timestamp so the in-game map flag can be inspected.

The repository also includes an offline ticket parser and reproducible tests.

Write-up: [YOUR GITHUB REPOSITORY URL]
```

A repository cannot be guaranteed to go viral. Clear evidence, an accurate explanation, reproducible code, and a useful tool give it a better chance of being shared than exaggerated claims or keyword stuffing.

---

## 18. Final notes

The central lesson of Dadnuvo 2 is that a protocol patch must be analyzed from the new client rather than approached with the old exploit unchanged. The Version 2 marker, checksum initialization, network port, and time limit all matter.

The important technical chain is:

1. identify the new `DN\x02` ticket marker;
2. map the 16-byte ticket fields from the disassembly;
3. reproduce the custom CRC-32C-based checksum exactly;
4. validate a ticket before changing it;
5. refresh its timestamp and keep the duration within the two-minute limit;
6. recalculate the checksum so the modified ticket remains valid;
7. relay client and server UDP datagrams without changing unrelated data;
8. use the longer-lived time window to reach the map flag and read its characters carefully.

The author reports that the flag was visible on the map and successfully read character by character after using the timer-refresh approach. Add the screenshots from the actual successful run and insert the exact recovered flag before publishing the final public version.

### Responsible use

This material is written for the named TUCTF challenge and its supplied game client. Use the relay only in the authorized competition environment. Do not adapt it to intercept or alter traffic for systems where you do not have permission.

**Challenge:** Dadnuvo 2: Grounded  
**Authors:** Codi West & Kyle Cook  
**Event:** TUCTF
