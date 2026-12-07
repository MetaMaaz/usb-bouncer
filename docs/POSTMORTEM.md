# usb-bouncer — Postmortem (v1.0.0)

Written after the v1.0.0 tag, once the tool had run on a real Mac
(MacBook Air, Apple silicon, December 2026) against a real device (SanDisk
3.2Gen1 flash drive, VID 0x0781 PID 0x55a9). It covers what the threat model
missed, what the HID detector's false-positive rate actually is, and what I
would build differently.

## The pattern behind most of the mistakes

Nearly every bug in this project began as a value taken from a guide or from
memory and written into a document before it was checked against the machine.

- **The wrong data source.** The plan said `system_profiler SPUSBDataType`. On
  current macOS that type does not exist, and the command returns empty output
  instead of an error. The mistake got through Phase 0, Phase 1, a merged
  DESIGN.md and a merged THREAT_MODEL.md. Every field name in the guide was
  wrong as well. The real type is `SPUSBHostDataType`, with keys like
  `USBDeviceKeyVendorID`.
- **The prompt in THREAT_MODEL section 7.** It said the permission prompt
  "names an executable". On a real run it named the terminal app the command
  was started from. When a coding agent ran the test suite, it named the
  agent ("claude"). usb-bouncer never appeared in it at all.
- **A package that didn't exist.** The first optional extra pointed at a pyobjc
  package that is not on PyPI, and so did the plan's route to IOKit (there is
  no `pyobjc-framework-IOKit`).
- **Tool drift.** Ruff 0.16 grew its default rule set from 59 to 413 rules.
  With nothing pinned, CI would have gone red on a push that changed no code.

The fix is boring: run the command and read the output before writing the
claim down. Recorded fixtures (real `system_profiler` and `ioreg` captures,
with serials scrubbed) made it a habit instead of a resolution.

## What the threat model missed

**macOS placeholders look like data.** Real hardware reports a missing serial
as the literal string `"Not Provided"`. That was 11 of 12 devices on a Dell
dock. The `missing_serial` rule as first specified fired on neither branch, so
on real hardware it scored nothing. The parser keeps the string as-is, because
"the device declined" and "macOS had nothing to print" are different facts.
The rule now treats the placeholder as absent.

**Genuine devices fail the "honest descriptor" check.** The model assumed a
mismatch between the manufacturer string and the vendor that owns the VID
was suspicious. A genuine SanDisk drive calls its manufacturer `" USB"`,
leading space included. `vendor_string_mismatch` ships switched off for that
reason. Descriptor strings are attacker-controlled, but they are also
vendor-controlled, and vendors are sloppy.

**Permission goes to the parent process, not the tool.** Input Monitoring is
granted to whatever sits at the top of the process chain, usually the terminal.
Every program later run from that terminal inherits the right to read every
keystroke on the machine. The model treated the grant as a decision about
usb-bouncer. In practice it is a decision about the terminal, which is a
much bigger thing to trust.

**The test suite was part of the attack surface.** The end-to-end detector
test posts real key events into the session. A plain `pytest` on a Mac
therefore asked for keystroke access, and with Accessibility granted it would
have typed into whatever window had focus. The test is now opt-in
(`USB_BOUNCER_HW_TESTS=1`) and skips when macOS refuses the tap.

**A timing alert can't name a device.** The event tap sees one merged stream
from every keyboard. A burst means "machine-speed typing happened while this
device was attached", not "this device typed it". The threat model already
says this; what it understates is how much it limits the alert as evidence.

## False-positive rate of the HID detector

Not measured yet, and I'm not going to pretend otherwise. What exists so far:

- One short session of normal typing on real hardware with `watch --hid`.
  No alert fired. That proves nothing about the rate, since the detector
  judges windows of 10 keystrokes and the run was brief.
- The synthetic test on macOS: 12 key events 80 ms apart raise no alert, and
  12 posted back to back raise exactly one.

To get a real number: run `watch --hid` through a full working day of normal
use (typing, an IDE with autocomplete, a password manager filling forms,
text-expander snippets), count `hid_timing_alert` lines in the log, and
divide by hours. Autofill and snippet tools are the expected false positives,
because they are, honestly, keystroke injection with consent.

## Not yet verified on hardware

- A real keystroke injector (pico-ducky or similar). This is what the tool
  exists to catch, and it has not been seen working end to end.
- A device behind a hub. The ioreg de-duplication was only tested on
  hand-built trees.

## What I would redesign

**IOKit notifications, written in Swift.** Polling `ioreg` once a second is
testable and cheap (about 50 ms per poll), but a device that attaches and
detaches between polls is invisible, and an injector can start typing before
the next poll sees it. That's why the detector runs for the whole session
instead of waking on attach. A small signed Swift helper subscribing to
`IOServiceAddMatchingNotification` would fix both. It would also give the
permission prompt a real code-signing identity, which fixes the trust problem
above.

**Per-device attribution.** IOHIDManager can report which device produced an
input value, which the session-wide CGEventTap cannot. That turns "something
typed fast" into "this device typed fast", which is the alert you actually
want.

**ATT&CK tags.** Timing alerts shipped in v1.0.0 tagged T1056.001 (Input
Capture: Keylogging). That describes what the detector does, not what the
attacker does. After v1.0.0 they were changed to T1059 for the commands typed
plus T1200 (Hardware Additions) for the device.

**Verify before documenting, by default.** Every claim about tool output now
needs a fixture or a command transcript in the PR that makes it. I'd have
that rule from day one rather than learning it from `SPUSBDataType`.
