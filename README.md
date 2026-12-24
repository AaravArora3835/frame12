# Frame 12

A real-time Wi-Fi deauthentication attack detector. Runs on a laptop with a wireless adapter in monitor mode, watches for deauth frames (802.11 management frame subtype 12, which is where the name comes from), and alerts the second it sees an attack happening.

![Frame 12 dashboard turning red during a replayed deauth attack, then back to green after it stops](frame12-demo.gif)

*Replay of my logged targeted attack through the dashboard, at 4x speed.*

## Why

Deauth attacks kick devices off Wi-Fi silently. No password needed, no warning, nothing that looks different from a normal dropped connection. Most people who get hit by one just assume their router glitched, because there's no way to tell the difference. The attack is invisible by design, and this tool makes it visible.

## How it works

- Sniffs 802.11 management frames with Scapy, in monitor mode
- Tracks deauth frame count per source MAC over a rolling 10 second window
- Alerts when a source sends 10 or more deauth frames in that window. I picked 10 because my baseline run on normal traffic didn't pick up any deauth frames at all, so 10 from one device in 10 seconds is well outside normal
- Logs every event to CSV
- Shows all of it through a live terminal dashboard built with `rich`: a status panel that turns red during an attack and goes back to green about 10 seconds after it stops, a live table of current rates per device, and a rolling alert log

## Results

I did three runs, all on my own devices and my own network. In both attacks the alert came in under 0.1 seconds, counted from the first deauth frame the adapter picked up.

| Run | Log | Deauth frames captured | Frames flagged | Time to first alert |
|---|---|---|---|---|
| Baseline, no attack | `baseline.csv` | 0 | 0 | n/a |
| Targeted attack | `medium_rate.csv` | 3,035 | 3,017 | 0.07 seconds |
| Broadcast attack | `broadcast.csv` | 4,044 | 4,026 | 0.01 seconds |

"Captured" means frames my adapter heard. I didn't log how many the attack sent, so these numbers aren't a detection rate.

Each attack run has 18 frames that weren't flagged. In the targeted run, that's the first 9 frames from each of the two source addresses, since the alert starts at the 10th. In the broadcast run, 9 are from the attack for the same reason, and the other 9 are from four other addresses that sent 1 to 4 frames each. None of those four set off an alert.

The baseline run had no deauth frames in it, so it doesn't say much about false alarms. A longer capture on a busy network would.

Raw logs are in the repo if you want to check the numbers yourself. MAC addresses in the logs are masked to the vendor prefix (the first three bytes), so the devices stay distinguishable without being identifiable.

The weirder result: some of my test devices resisted the attack entirely, which is Protected Management Frames (part of WPA3) doing its job. But it wasn't consistent. The exact same phone was vulnerable on one connection and protected on the next connection to the same network. My best guess is that my router has PMF set to optional instead of required, so it gets renegotiated every time a device connects instead of being guaranteed session to session. I haven't confirmed this by checking the RSN capability bits in Wireshark yet, so take it as a hypothesis, not a proven result. It's the next thing I want to check.

## Ethics

All testing in this repo was done against devices and networks I own. Sending deauth frames at a network you don't have permission to test is illegal. This tool is built for detecting and understanding the attack, not for running it against anyone else.

## Requirements

- Linux (I used Ubuntu 24.04)
- A wireless adapter that supports monitor mode, to run the detector (I used an Alfa AWUS036ACM, MediaTek MT7612U chipset)
- The same adapter also needs to support packet injection if you want to reproduce the test attacks yourself, not just run detection
- Python 3, with `scapy` and `rich` installed (`pip install -r requirements.txt`)

## Running it

Put the adapter into monitor mode first. The interface name below is whatever `airmon-ng` renames it to on your system, check with `iwconfig` if you're not sure:

```bash
sudo airmon-ng start <your interface>
```

Then run the dashboard:

```bash
sudo python3 dashboard.py
```

Or the plain logging version without the UI:

```bash
sudo python3 detector.py
```

Both scripts have the interface name set near the top as `INTERFACE = "wlan0mon"`, change that line if yours comes up differently.

## What it doesn't do yet

It can't tell you who the attacker is. Deauth attacks fake the source address, so the MAC in the alert is the one being impersonated. It also counts per address, so someone who kept switching fake addresses could stay under 10 on each one.

It doesn't block the attack or notify you anywhere outside the dashboard itself. Pushing an alert to a phone is the obvious next step, and eventually prompting a user to turn on required PMF if the tool sees their router isn't enforcing it.

This started because my grandma's tablet kept dropping off her Wi-Fi and she figured it was broken. It probably was, but a deauth attack would have looked exactly the same from where she sat, and she'd have had no way to tell.
