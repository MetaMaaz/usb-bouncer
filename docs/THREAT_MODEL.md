# Threat Model — usb-bouncer

## 1. Scope

usb-bouncer is a userspace macOS command-line tool that inspects USB devices
attached to the host and reports whether their descriptors and behaviour show
indicators consistent with a BadUSB or keystroke-injection attack.

It is a **detection and triage aid, not a prevention control**. It cannot block
a device, and it cannot tell you a device is safe — it can only tell you that a
device looks unusual, and say precisely why. Every verdict is an assertion about
*indicators*, not about intent. A GREEN verdict means "nothing this tool checks
for fired," which is a much weaker claim than "this device is benign," and the
tool's output is written to make that distinction visible rather than to hide it.

The tool runs unprivileged, in userspace, on the machine being defended. It does
not require kernel extensions, a signed system extension, or root. That
constraint is deliberate and it shapes everything in the "out of scope" section
below.

## 2. Assets

What a malicious USB device can reach on a macOS host, and therefore what this
tool is defending:

- **The keyboard input stream.** A device that claims to be a keyboard is
  trusted by the OS as a keyboard. macOS has no mechanism to distinguish a
  human pressing keys from a microcontroller replaying a script. This is the
  highest-value asset because it is the one the OS itself cannot protect.
- **The interactive user session.** Injected keystrokes execute as the logged-in
  user — opening Terminal, running a curl-to-shell one-liner, granting a TCC
  prompt. Note this is *user-level* execution, not admin. Privilege escalation is
  a separate, subsequent step that this tool does not attempt to detect.
- **Mounted storage and the files reachable from that session.** Anything the
  user can read, an injected payload can read and exfiltrate.
- **The user's trust that a device is what it physically appears to be.** A cable,
  a charger, and a flash drive are all objects users plug in without thought. This
  asset is not technical, but it is the one every USB attack actually exploits,
  and it is the reason a tool like this needs to exist at all.

## 3. Adversary

The adversary has **brief physical access** to the host, or to something the
victim will voluntarily plug into the host. They have no prior remote foothold,
no credentials, and no persistence on the machine before the device is attached.

Concrete scenarios in scope:

- **Evil maid.** Unattended laptop in a hotel room, office, or library; the
  attacker plugs in a device for seconds and leaves.
- **Drop attack.** A "found" USB stick in a car park or lobby, plugged in by a
  curious or helpful user.
- **Supply-chain / lookalike swap.** A charging cable or dock is substituted for
  a visually identical one containing an embedded HID implant (e.g. an O.MG-style
  cable).

Out of the adversary model: any attacker who already has code execution on the
host. If they are already inside, the USB layer is not where you catch them, and
nothing in this tool would help.

## 4. In-scope threats

Each threat is mapped to its MITRE ATT&CK technique and to the specific detector
that addresses it.

### 4.1 BadUSB / HID masquerading — T1200 (Hardware Additions)

A device physically shaped like a flash drive, cable, or charger enumerates as a
Human Interface Device. The OS trusts it as a keyboard because the USB spec has
no notion of a device lying about its class.

*Detection:* descriptor analysis. A device presenting an HID interface class
(0x03) when its form factor and other descriptors suggest storage is scored
heavily.

### 4.2 Keystroke injection — T1059 (Command and Scripting Interpreter) + T1200

The classic Rubber Ducky pattern: once trusted as a keyboard, the device types a
payload faster than any human could. T1059 covers whatever the injected
keystrokes actually execute; T1200 covers the device that typed them. An earlier
draft used T1056.001 (Input Capture: Keylogging), which describes reading
keystrokes, not injecting them.

*Detection:* keystroke-timing analysis. Sustained inter-arrival times below a
human threshold (~40 ms median over a rolling window) indicate a machine, not
a person. See §6 for the attribution limit and §7 for the privacy constraint
on this detector.

### 4.3 Composite device tricks — T1091 (Replication Through Removable Media) + T1200

A device exposing both mass-storage (0x08) and HID (0x03) interfaces: it mounts
as a legitimate drive to allay suspicion, while the HID interface delivers the
payload. This is the flagship rule.

*Detection:* interface-class enumeration through `ioreg`, from v0.2.0. A device declaring both classes scores RED on that rule alone.

### 4.4 VID/PID spoofing and descriptor inconsistency — T1200

A device claims a Vendor ID belonging to a reputable manufacturer while its
descriptor strings, serial number, or interface layout contradict that claim.

*Detection:* cross-checking the claimed VID against the public USB ID database
and flagging missing, placeholder, or all-zero serial numbers. Comparing the
vendor name against the device's own manufacturer string is implemented but
disabled by default, because it fires on legitimate hardware: a SanDisk drive
reports its manufacturer as " USB".

## 5. Out of scope

The following are real USB attack classes that this tool deliberately does not
address. The reason is the same for all of them, and it is a design decision
rather than an oversight: **detecting these requires kernel-level or hardware
instrumentation, and usb-bouncer is constrained to unprivileged userspace.**
Building them would mean shipping a kernel extension or system extension — a much
larger attack surface in a tool whose entire purpose is to reduce attack surface.

- **Firmware-level attacks.** Reflashing a device's controller firmware (the
  original BadUSB research). The malicious behaviour lives below the descriptor
  layer this tool reads.
- **USB Killer / electrical attacks.** A capacitor bank that destroys the port.
  This is a hardware problem with a hardware answer (a data-only "USB condom");
  no software can detect or prevent it.
- **Kernel and driver exploits over USB.** Malformed descriptors that trigger
  memory corruption in the USB stack itself. By the time the tool parses the
  descriptor, the vulnerable code has already run.
- **DMA attacks over Thunderbolt/PCIe.** These bypass the USB layer entirely and
  are addressed by IOMMU/VT-d, not by descriptor inspection.

## 6. Detection limits and known evasions

This section is deliberate. A threat model that only lists what a tool catches is
marketing, not engineering.

**A competent attacker defeats both detectors.** Clone a legitimate VID/PID pair
from a real vendor, populate the descriptor strings and serial number
consistently, and type the payload at a plausible human cadence with randomised
inter-key jitter. The descriptor checks find nothing anomalous, and the timing
detector sees a fast but human typist. Every indicator this tool relies on is
attacker-controlled data. That is the fundamental ceiling of descriptor-based
detection, and no amount of rule-tuning raises it.

**The flagship rule only fires through `scan`.** `system_profiler
SPUSBHostDataType` returns device-level fields (VID, PID, serial number, link
speed, location) but exposes no `bInterfaceClass` values and no indicator that a
device presents mass storage. The "storage-class device that also presents HID"
rule therefore has neither of its inputs from this source. The `list` command
still reads `system_profiler` and reports descriptors without judging them.
`scan` reads `ioreg`, which does expose interface classes, and is the only
command that produces verdicts.

**The timing detector has an irreducible false-positive rate.** Fast human
typists, key-repeat, IDE autocomplete, and paste-like input from other tools can
all dip below the threshold briefly. This is why the detector requires a
*sustained* burst rather than a single fast interval, and why both the threshold
and the window length are configurable. A measured false-positive rate will be
published in `docs/POSTMORTEM.md` after v1.0.

**A timing finding cannot be pinned to a device.** The event tap sees one
stream: everything typed in the session, from every attached keyboard and from
the built-in one. It cannot tell you which of them produced a given burst. So a
RED timing verdict means automated-looking typing happened while this device was
attached. It does not mean this device did the typing. Read the descriptor
evidence and the timing evidence together, not as separate verdicts.

**Scoring is heuristic, not probabilistic.** The weights in `rules.yaml` are
engineering judgement, not calibrated likelihoods. They are tunable precisely
because they are guesses, and they are exposed in config rather than hardcoded so
that a user can disagree with them.

## 7. Privacy constraint on the HID detector

The keystroke-timing detector installs a `CGEventTap` on the global key-down
event stream. **Mechanically, this is the same primitive a keylogger uses**, and
that fact deserves to be stated plainly rather than buried.

The tap exists only while `usb-bouncer watch --hid` is running. Without
`--hid` no tap is created and the permission is never requested.

The detector records **only the arrival timestamp of each key-down event**, in a
fixed-size ring buffer. Old timestamps get overwritten as new ones arrive, so
the buffer never grows and no input history builds up across a run. It reads two
fields from each event, the timestamp and the auto-repeat flag. It never
reads `kCGKeyboardEventKeycode`, never writes event data to disk, never
transmits it, and never puts typed content in a report. The tap runs in
listen-only mode, so it cannot modify, suppress, or inject events.

The detector needs the macOS permission that gates listening to global key
events. For a listen-only tap that is Input Monitoring; Accessibility is the
gate for taps that can modify events. That is a serious permission to hand out. Grant it only to a build
you trust, and revoke it when you are not running timing analysis.

Reading the source and installing the tool are two different trust decisions.
The source is there to inspect. A wheel pulled from a package index is not the
thing you inspected. usb-bouncer does not ship as a signed application bundle,
so the permission prompt does not name usb-bouncer at all. On a real run
(macOS, December 2026) the Input Monitoring prompt named the terminal app the
command was started from, and the grant went to that terminal. The dialog is
titled "Keystroke Receiving" and reads: "[app] would like to receive keystrokes
from any application." When the test suite was run by a coding agent, [app] was
the agent ("claude"), not usb-bouncer or Python. The prompt names whatever
process sits at the top of the chain, so it tells you who will hold the
permission, not what will use it. Every program
later run from it inherits the same access, and the prompt gives you no
code-signing identity to check against the source you read. Install from a published package
and you are trusting the distribution path as well as the code.

One part of this is enforced mechanically. A test fails if the constant
`kCGKeyboardEventKeycode` appears anywhere in the package, and the detector
cannot ask macOS which key was pressed without naming it. The test checks a
name, not behaviour: it would not catch code that built the constant's numeric
value by hand. The rest of this section still rests on source inspection.
