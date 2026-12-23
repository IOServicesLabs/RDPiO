# Hyper Accelerator

Hyper is rdpio's own low-latency stream for gaming. RDP's graphics path tops
out at 60 fps (the session's virtual display) and buffers more than a game
wants; Hyper streams the host's real monitor at its full refresh rate (120,
144, 240 Hz), encoded on the GPU, over encrypted UDP.

## Two ways to connect

| | Direct mode (recommended) | RDP handoff |
|---|---|---|
| Sign-in | A separate **Hyper password** | Your Windows credentials over RDP |
| RDP needed | No | Yes (then it steps aside) |
| Lock screen / sign-in screen / UAC | Streamed and usable | Not reachable |
| Host side | Windows service (`--hyper-service-install`) | Logon task (`--hyper-install`) |

Devices needn't run the same rdpio: sign-in settles on the newest protocol
both speak, and a host hands its newer rdpio to the devices that connect (see
[Updates and versions](#updates-and-versions)).

## The launcher

Start `rdpio.exe` with no arguments for the launcher. It has five pages:

- **Connections:** quick connect, saved connections and recent ones. Each
  saved connection has its own options:
  - how it connects: Remote Desktop, RDP + Hyper, or Hyper Direct;
  - what it's tuned for: games or work and text;
  - codec, frame rate, full screen, latency, printer and drives.

  Passwords are kept encrypted for your Windows account. A session that
  fails says why.
- **Workspace:** saved connections in folders, and sessions side by side in
  tabs inside the launcher window.
- **This PC:** sets this PC up as a Hyper host. It installs the service,
  sets the Hyper password, adds the virtual display, and lists the addresses
  to connect to (the Tailscale one works from anywhere). Windows asks for
  administrator permission for these steps.
- **Activity:** what the launcher and every session are logging, live.
- **Settings:** theme, whether the launcher stays open after connecting,
  what new connections start with, updates, and the keyboard shortcuts.

Each session runs in its own process. The launcher needs the Microsoft Edge
WebView2 Runtime (part of Windows 11, installable on Windows 10); without it
rdpio says so in a message box, and sessions still start from a terminal
(`rdpio --host <pc> …`). The older `--classic-hub` window is gone: the flag now
opens the launcher.

## Host setup (the gaming PC), once

The launcher's **This PC** page does this for you. Or, in an **elevated**
PowerShell, from wherever rdpio.exe is:

```powershell
.\rdpio.exe --hyper-service-install
```

It asks for a Hyper password (twice; any length), copies rdpio.exe to
`C:\Program Files\rdpio\` (the service runs that copy, which only
administrators can change), installs and starts the `rdpioHyper` service, and
allows UDP 47998 through the firewall. The service then keeps itself up to
date from GitHub (see [Updates and versions](#updates-and-versions)); after
installing a build by hand, run the install again to refresh the copy. Change the password later with
`--hyper-set-password` (it applies from the next sign-in; a laptop that saved
the old one asks again); remove the service with `--hyper-service-uninstall`
(the copy in Program Files stays). Stopping or removing the service while a
client is connected ends the stream cleanly: the host's audio and displays are
put back and the PC locks.

Optional host flags (append to the install command):

| Flag | Effect |
|---|---|
| `--hyper-mbps <N>` | Bitrate ceiling (default 80) |
| `--hyper-size <WxH>` | Stream a smaller picture (GPU-scaled), e.g. `1920x1080` over the internet |
| `--hyper-fps <N>` | Cap the refresh rate the monitor is switched to |
| `--hyper-keep-monitors` | Leave the host's other monitors on while streaming (by default only the streamed, primary one stays on, so nothing opens where the client can't see it) |
| `--hyper-port <N>` | UDP port (default 47998) |

For game audio to go to the client instead of the host's speakers, and for the
client's microphone to reach host apps, the host needs virtual audio devices:
**Steam** installs "Steam Streaming Speakers/Microphone" (used automatically);
VB-Audio CABLE works for the mic too. While streaming, the host's default
microphone is the virtual one, so apps set to **"Default"** hear the laptop's
mic. An app set to a particular microphone (Discord, say, on the PC's own
"FrontMic") can't: the laptop then shows a notice naming the app and the
microphone it uses.

The **laptop's camera** shows up on the host as **"rdpio Camera"** (Windows 11
hosts). Pick it in the app (Discord, Teams, a browser); the laptop's camera, and
its light, turn on only while an app on the host uses it. `rdpio
--hyper-camera-test`, run as administrator on the host, checks the host side
without a laptop. `RDPIO_HYPER_CAMERA=0` on the laptop keeps its camera to
itself. The laptop compresses the camera on the graphics chip that drives
its screen (Quick Sync on an Intel laptop; on an NVIDIA desktop, measured:
0.5 ms of processor time a frame against 2.9 for Windows' software
encoder), falling back to the software encoder where there's none;
`RDPIO_CAMERA_CPU=1` forces the software one. (RDP's camera redirection
gets the same.)

## Connecting (the laptop)

```powershell
rdpio.exe --host <gaming PC> --hyper --direct --fullscreen --low-latency
```

Enter the Hyper password once; it is remembered for that host (encrypted with
your Windows account). If the PC is locked you see the lock screen in the
stream — sign in there as usual.

From the launcher, a Hyper Direct connection asks for the password itself and
remembers it only when you tick **Remember it on this PC** (on a saved
connection; its editor's **Forget the saved Hyper password** forgets it again).
A password the host turns down is forgotten, and the next Connect asks for it.
A password an older rdpio remembered for the host is taken over by the saved
connection the first time it connects.

The keys below are shown on screen for the first seconds of a session (not
again after a reconnect): a Remote Desktop session shows Ctrl+Shift+Q,
Ctrl+Shift+M and Ctrl+Alt+End; a Hyper stream all eight, without
Ctrl+Shift+F in a Workspace tab. Ctrl+Shift+M, Ctrl+Shift+K, Ctrl+Shift+O
and Ctrl+Shift+R say on screen for a moment what they did. The launcher's
Settings page lists the same keys.

| Key | Action |
|---|---|
| Ctrl+Shift+Q | Disconnect (the host locks) |
| Ctrl+Shift+M | Lock the mouse in (relative aiming for games). Again to release |
| Ctrl+Alt+End | Ctrl+Alt+Del on the host (lock screen, security options) |
| Ctrl+Shift+K | Win, Alt+Tab, Alt+F4, Ctrl+Esc: to the host (the default) or to the laptop (Hyper only) |
| Ctrl+Shift+O | Office mode on/off: crisp text (see below) or game mode (Hyper only) |
| Ctrl+Shift+R | Live downscale stream resolution (100% Auto → 75% → 50% with FSR upscale) for higher FPS in fast-twitch games (Hyper only) |
| Ctrl+Shift+S | Stats overlay: fps, latency, round trip, bitrate, loss (Hyper only; in plain RDP it reaches the remote app) |
| Ctrl+Shift+F | Fullscreen or a window, on the screen the window is on (Hyper only, not in a Workspace tab; the stream fits the window) |

At the host's own keyboard:

| Key | Action |
|---|---|
| Ctrl+Alt+F12 | Take the PC back: the stream ends and its own keyboard and screen have it again |

In the launcher window:

| Key | Action |
|---|---|
| Ctrl+N | New connection |
| Ctrl+F | Find a PC (on Activity: filter the log) |
| Ctrl+Tab | Workspace: the next tab (with Shift, the one before) |
| Ctrl+W | Workspace: close the tab |
| Ctrl+B | Workspace: hide the list, so the session gets the window (again to show it) |

While the stream's window is in front (or, in a Workspace tab, while the
session has the keyboard), Win, Alt+Tab, Alt+F4 and Ctrl+Esc act on the
host, as if you sat at it. To use them on the laptop, press Ctrl+Shift+K
(again to give them back), or click another window. Ctrl+Alt+Del always
stays on the laptop, so there's always a way out.

A full-screen session (Remote Desktop or Hyper) has a bar at the top centre
of its screen: it shows for the first 3 seconds, then whenever the pointer
touches the top edge there (never while the mouse is locked in). Its
buttons: **Pin** (keep it shown), **Minimize**, **Window** (leave full
screen; one-window sessions), **Stats** (Hyper), **Save** (keep this
connection; not in Hyper Direct) and **Disconnect**. If you go by the
hotkeys, turn it off in the launcher (Settings → Shortcuts), or start a
session with `RDPIO_NO_SESSION_BAR=1` set. Full screen opens on
the screen the pointer is on, which is the launcher's when you connect from
it.

**On battery** the client saves power where you won't see it:

- It decodes and draws on the GPU the screen is attached to: on a laptop
  with two GPUs, the integrated one, so the discrete GPU can switch off
  (and no frame is copied across to the screen's GPU). Plugged in, it uses
  the fastest. Plugging in or out mid-stream moves it in place, with one
  fresh picture. `RDPIO_GPU=display` or `performance` overrides it.
- On a still screen it wakes the CPU less: the 1 ms timer goes after 2 s
  with no picture and no input (back with the next key or mouse move), and
  the network thread checks in less often.
- The speakers close after 10 s of silence and open again with the next
  sound. The host sends no audio while it plays only silence (an app holding
  the device open), so they really do.

Plugged in or not, it does no work no one sees:

- **Hidden means paused.** Minimized, on another virtual desktop, the laptop's
  screen off (timed out, lid closed) or the laptop locked: the host encodes
  and sends nothing, and the client hands back what the stream held — Wi-Fi
  may nap and scan again, the screen and the PC may sleep. Seen again, the
  next picture comes at once.
- **The screen may dim on a still picture.** While the picture moves (a video,
  a game) the screen stays on, as for any video player. A still one with
  nobody at the controls dims and sleeps on the laptop's own timeout; your
  input in the window counts as using the PC.
- **Frames the screen can show, no more.** A laptop that drops from 240 Hz to
  60 on battery tells the host, which streams at 60 (never above what was
  agreed at the start) — not 240 frames a second to decode and throw away.
- **One pass to the screen.** A picture shown 1:1 with nothing over it goes
  from the decoder straight into the window's backbuffer: no copy through a
  framebuffer, no scaling pass. Where the display has an NV12 overlay plane
  (most Intel laptops), it goes there instead and the display hardware
  converts and composes it — the GPU's 3D engine and Windows' compositor stay
  idle, as for a video player. The log says which (`video on a hardware
  overlay plane`, or why not); `RDPIO_VIDEO_LAYER=0` turns the overlay off.
- **No parity copies on a clean link.** After 10 s without a lost packet,
  small frames go without forward error correction (it would double them);
  the rare loss is repaired from a long-term reference, and the first loss
  turns it back on. The client reports back every 100 ms instead of 50 while
  nothing is lost.
- **The stream fits the window.** In a window smaller than the laptop's
  screen (a Workspace tab, a restored window), the host scales the stream
  down to it a moment after the window stops changing size — every frame
  encoded, sent and decoded that much smaller (1200x800 instead of a
  1440p desktop: 5.7 -> 2.2 Mbps in the selftest) — and back up as it grows.
- **Fewer audio packets.** The microphone goes in 20 ms packets (what call
  apps send themselves) and sends next to nothing in the pauses between
  words; in office mode game sound goes in 20 ms packets too. Each packet
  also carries a copy of the one before only after a loss. Measured through
  the whole path: a tone 198 -> 99 packets in 2 s (51 -> 23 KB), a pause
  87 -> 32. An older host or client gets 10 ms packets as before.

The host helps too, plugged in or not:

- **Still-screen trickle (office mode).** Nobody has touched the keyboard,
  mouse or controller for 0.3 s, and the screen changes only in small ways (a
  clock, a caret, a spinner)? Frames then go out at about 12 a second instead
  of 60, and at 5 a second after 2 s with nobody at the controls. The newest picture always gets through. The next input, or a big
  change such as scrolling, a video or a new page, brings the full rate back
  with the very next frame.
- **Sharpening scales with the change.** After a change, office mode
  re-encodes the still picture a few times, finer each time. A new page gets
  up to a second of that; a caret blink gets two frames.

The host's log line shows how often it trickled (`trickle_pct`), the audio
packets a second (`audio_pps`), and the GPU's graphics/encoder clocks
(`gpu_mhz`).

Decoded pictures are drawn straight from the decoder's own memory, not
copied out first (any GPU that allows it).

Client flags: `--hyper-fps <N>` (ask for this frame rate; default: your
display's), `--hyper-codec h264|hevc`, `--hyper-vsync`, `--hyper-password <PW>`.

**Codec, chosen automatically:** HEVC wherever the client's GPU decodes it:
on an NVIDIA host it encodes faster than H.264 (1.2 vs 1.35 ms a 1080p frame)
and looks better for the same bits (+0.3 to +2.3 dB at 6-25 Mbps, about a
third less bandwidth for the same picture). A client decoding on its CPU gets
H.264, the lighter of the two there. `--hyper-codec` forces either.

**AV1** (RTX 40 hosts and newer, NVENC's AV1): a client that lists "av1" first
gets it, 3-5 dB better than HEVC for the same bits. With an NVIDIA driver
from 570 (NVENC API 13.0) it keeps long-term reference frames like HEVC, so a
loss is repaired from an older frame; with an older driver every loss costs a
keyframe (better on a clean link, worse on a lossy one). Only the Android
app asks for it, and only when switched on (`debug.rdpio.av1`, see
[android.md](android.md)); a host without AV1 skips the name. At the rates
a path off the host's network carries it's worth the most: measured on an
RTX 4080 SUPER at 2560x1600 (`av1_against_hevc`: a page scrolling under a
window of noisy video), 2 / 4 / 6 / 10 Mbit/s: +2.3 / +3.8 / +2.4 / +1.9 dB
of luma over HEVC, AV1 at 4 Mbit/s as sharp as HEVC at 6, encoding no
slower. The Windows client names it only when forced (`--hyper-codec av1`,
not in the launcher), needs Windows' AV1 decoder (the AV1 Video Extension)
and a GPU that decodes it, and hasn't been run that way end to end.

**Resolution, matched to the laptop:** with the **rdpio Display** driver on
the host (`drivers/rdpio-display`, installed with the service when it ships
beside rdpio.exe), the host makes a display just for the laptop:
- exactly its resolution and refresh rate, so a Surface gets 2256×1504 3:2 with
  no scaling and no bars;
- at its display scale, so text is the size the laptop's own desktop uses.

That display is the host's only one while you stream. The host's own screens
come back when you disconnect.

rdpio Display also hands each frame straight to the encoder on the GPU,
without Desktop Duplication, and sends the pointer beside the picture
instead of in it, so moving the mouse re-encodes nothing.

Until rdpio Display is signed, the open-source **Virtual Display Driver**
does the same job. It's signed, so no test mode is needed. Install it on the
host with `winget install VirtualDrivers.Virtual-Display-Driver`. rdpio uses
it whenever its own driver isn't running:
- it turns the driver on only while a device streams;
- it adds the device's exact mode to the driver's settings for that stream,
  then puts your settings back.

Without the driver, the stream is the laptop's screen size: the host scales
its desktop down to it on its GPU (never up), so the laptop decodes exactly
what it shows, 1:1.
- A laptop screen bigger than the host's desktop gets the host's full
  resolution and upscales the rest (`--upscale`).
- A desktop of another shape than the screen (16:9 on a 3:2 Surface) keeps
  its shape, with black bars. The mouse maps to the picture.
- **Auto resolution**, as in the Android app (`rdp_hyper::autores`): when the
  link falls behind and the bits per pixel run short (~1 Mbps to a 2560x1440
  window), the Windows client asks for 75/50% of the window (33% in office
  mode) and upscales it with FSR+RCAS (office mode: bicubic; `--upscale`
  overrides both); it goes
  back up after 10 s clear. `--hyper-scale auto|100|75|50|33` pins it, and so
  does an explicit `--render-scale`.

`--hyper-size` on the host overrides all of this.

**A laptop without a working GPU driver** (Device Manager shows "Microsoft
Basic Display Adapter") still gets a picture, decoded and converted on its
CPU, in H.264 (the lighter of the two there). Expect lower frame rates and
more latency than with the driver installed; the start-of-stream hint says
so.

**Office mode** (`--hyper-office`, or Ctrl+Shift+O at any time): for work
rather than games — text stays crisp, video still plays. The host encodes at
60 fps with a bigger budget for bigger screens (30 Mbps at 1080p, up to 60
for a 3000x2120 tablet: new text there is as sharp after half a second as
it was after a full one), lets a frame take a quarter second's bits (a screen of new text
arrives sharp instead of blurring and then sharpening over a second), uses
the encoder's best-quality preset, prefers HEVC (when the laptop's GPU decodes
it), runs its monitor at the laptop's resolution when the monitor offers that
exact mode (text drawn natively, nothing scaled — your resolution comes back
when you leave office mode or disconnect), and switches its font smoothing to
greyscale while streamed (ClearType's
coloured glyph edges don't survive video and are tuned for the host's own
screen; put back afterwards). Measured on a screen of 1080p office text:
first-frame luma 18 dB in game mode → 44 dB in office mode. The trade:
about 8 ms more latency (the best-quality preset: ~11 ms capture to screen
instead of ~3), and a page of new text takes a few frames longer to arrive.

**Presentation:** frames are shown the moment they're decoded (no waiting for
vblank — on a G-Sync/FreeSync display that also means no tearing).
`--hyper-vsync` waits for vblank instead.

## What carries over

Picture (H.264/HEVC), game audio (Opus), microphone (only while a host app
listens, like RDP), camera (only while a host app uses it), keyboard and mouse
(incl. relative mouse), a touch screen's fingers, the host's
cursor shape, clipboard text, images and files (both ways, up to 4 GB),
resolution changes, and monitor consolidation. If the network drops, the
client reconnects by itself and the host keeps the session unlocked for 20 s;
closing the window locks the host immediately.

Fingers on a touch screen are Windows touch on the host, every finger as
itself: tap, flick to scroll, press and hold, pinch, rotate and the host's
edge swipes, from a Windows laptop as from the Android app. The fingers of
one moment reach Windows together, as a touch screen reports them. To see
them, turn on the host's Touch indicator (Settings → Accessibility → Mouse
pointer and touch): a circle a finger. A pen stays a mouse. A host that
takes no touch (before 0.3.0; before 0.4.4 when the stream starts from a
Remote Desktop session) gets the first finger as a mouse; so does any host
with `touch=0` in the client's `%PUBLIC%\rdpio-hyper-switches.txt` (read
when a stream starts), and a Windows client before 0.4.4 sends nothing
else. Windows 11's own three- and four-finger gestures and edge swipes on
the client go to the client's Windows before rdpio sees them (Settings →
Bluetooth & devices → Touch turns them off). A frame Windows won't take is
in the host's log as `Windows refused a touch frame`.

File copies go as fast as the network carries them: the bar is RDP's
(250 MB over a Wi-Fi LAN in 15 s), and anything slower is a bug. On a LAN
path the bulk lane isn't paced by the video's rate controller (`bulkfast`):
the reliable channel's own congestion window (slow start; halving on loss,
and on 25 ms of queueing over the least round trip, `bulkq`) finds the
path's rate, as TCP's does, with up to 4096 chunks (4.9 MB) in flight to a
current peer (256 to an older one). Elsewhere (relays, the internet) copies
use only what the stream leaves free. The pointer never waits behind them
(it has its own lane). A copy's sender logs `copied files all delivered`
with its time and rate. Pasted files appear at once (virtual files, as in
RDP), and stream in as they arrive. On a direct-mode host the agent runs as SYSTEM,
and Windows hides a file copy's list from SYSTEM (even impersonating the
user): it asks a short-lived `rdpio --hyper-clipboard-files` running as the
signed-in user for the copied paths, and reads the files with the user's rights.

A host whose display has gone to sleep is woken when a client connects (it
has to be on to be captured), and stays awake while streamed — as does the
client. Minimizing the client window pauses the stream (the host encodes
nothing, the laptop decodes nothing); restoring it resumes at once.

Paused for 10 s, the host also lets its GPU go: the encoder (NVENC) session,
the capture with its NV12 converter and frames, and the capture's D3D11
device (switch `pauserelease`). An open encoder session held a laptop's
discrete GPU (RTX 2070 Max-Q) at P3 with its memory at full clock, ~25 W,
with nothing encoded — and streams spend most of their time paused. Restored
(or a keyframe asked for), it's all rebuilt and starts with a keyframe; the
host log says `pause release: rebuilt in N ms` and when the first picture
went out (the aim: within 200-300 ms). `pausereleasedev=0` keeps the capture
and its device and lets only the encoder session go — to tell with
`nvidia-smi` which holds the GPU up. Expected: the NVENC session (its P-state
should fall towards P8 once it's gone); a GPU still at P3 with everything let
go is held by the virtual monitor, whose desktop it renders. Dropping the
device costs little (every capture opens its own anyway), and a live device,
idle or not, keeps a hybrid laptop's GPU in use, so it can't power off.

If the host's GPU driver resets or its encoder fails, the stream rebuilds
itself within a second or two; if the client's GPU resets, the client starts a
fresh renderer and rejoins. Neither ends the session.

## Over the internet (Tailscale / ZeroTier)

Connect to the host's Tailscale/ZeroTier address. Packets never exceed 1200
bytes (no fragmentation on either), lost packets are rebuilt from forward
error correction rather than resent, and the bitrate backs off as soon as
delay starts building while the stream is actually using its budget (delay
is measured to each frame's first packet, so a big frame's own time on the
wire isn't mistaken for a queue, and Wi-Fi power-save bumps on a near-idle
stream don't cut it). Prefer HEVC and consider `--hyper-size 1920x1080` and a
lower `--hyper-mbps` on the host for slow uplinks.

The host tells clients its local addresses when they sign in. A client that
signed in through the VPN and later finds itself on one of those networks
connects there directly next time (saving the VPN's own encryption of every
packet), and falls back to the address it was given if the host doesn't
answer there. `RDPIO_NO_LAN_PATH=1` on the Windows client turns this off
(and `RDPIO_NO_RX_NAP=1` its office-mode receive batching).

**Relayed paths and drops.** The host asks Tailscale (`tailscale status
--json`, every 10 s) how the client is reached and logs it ("path to the
client path=relay ord"); clients show it on their stats line and log
"Tailscale is relaying this connection (no direct UDP): expect lag" — a DERP
relay carries every packet over TCP via a server elsewhere (~1 Mbit/s,
seconds of queue). On such a path:

- Input packets carry the newest few events (a key or click until it went
  three times, a lone key-up again 5 ms later) and everything unacknowledged
  only once a round trip, instead of every unacknowledged event every time.
- A client takes 1.5 s of silence as suspect (it pings every 200 ms) and
  ~3 s as a drop, then signs in again at once, backing off from 250 ms. The
  host ends the old stream as soon as that sign-in arrives (only from the
  same IP, with a valid cookie) rather than after its own 6 s timeout.
- The virtual monitor of a stream whose client dropped is kept 15 s: a
  reconnect at the same size streams it again, skipping its removal and
  re-adding (~2 s) and the shuffle of the desktop's windows.

Sound on a bad path:

- **Bitrate follows the link** (`audiorate`): game sound drops from 128 to
  64 kbps when the video's rate falls below 3 Mbps and to 48 kbps (in 20 ms
  packets, half the per-packet headers a relay adds) below 1.5; back up above
  4 and 2. At 1 Mbps the full rate, headers and copies were a quarter of the
  link.
- **In-band FEC** (`opusfec`): receivers report every packet that never came
  (before the copy of the previous frame each packet carries repaired it), and
  the sender's Opus codes FEC sized for that loss — the mic always (speech
  mode), game sound by switching from the low-delay mode (which can't) to the
  general one (4 ms more look-ahead) while ≥2% is lost. Receivers decode the
  last frame of a gap from it. Simulated (frame copies on, as they are under
  loss): mic 22 → 33 dB at 10% loss, 16 → 27 dB at 10% in bursts; game sound
  19 → 23 dB at 10%.
- **Audio first** (`audiofirst`): the sound's sender thread runs at the video
  sender's priority, so a game holding every core can't delay it. (Audio
  never waited behind the video pacer: it's sent from its own thread, each
  video packet sealed only as it goes.)
- **Catch-up** (`catchup`): a backlog the jitter buffer holds 30 ms or more
  over its target for half a second — a relay's queue letting go — is cut out
  at once (0.5 s for 45 ms over, against 10 s of 0.5%-faster play), and every
  cut, including the cap's, is joined where the sound before and after match
  best and crossfaded over 5 ms instead of an abrupt splice (a click).

The picture on a bad path (host; each a switch, on unless said):

- **Standing queue** (`standingq`): even the fastest packet of each feedback
  window 100 ms late for half a second is a queue the link can't drain (a relay
  queues rather than drops): the bitrate is cut to what the link delivered
  while it stood, every second until it drains.
- **Drain mode** (`drain`): meanwhile the host encodes only 8 frames a second
  (frames skipped before encoding, so every reference holds) until the queue
  is gone — it drains at nearly the link's rate instead of a fifth of it.
  Logged as "drain mode: …" / "drain mode over"; `drain_fps` in the perf line.
- **One keyframe in flight** (`onekey`): clients ask for a keyframe every
  ~100 ms until one decodes; on a relay a 300 KB keyframe takes seconds, and
  each request answered queued another. Requests (and repairs only a keyframe
  could give) are collapsed into the one on its way until the client's
  feedback shows it arrived or was lost. `keys_collapsed` in the perf line.
- **Key probe** (`keyprobe`): a keyframe still on its way after 250 ms
  measures the link (the rate is cut to what arrives meanwhile) and only 8
  frames a second follow it. At a stream's start nothing else tells the host
  about the path until that first keyframe lands.
- **Delivery gap** (`gapcut`): over half a second the client received under
  half what the host sent — the link carries less, whatever the delay reads
  yet — the rate is cut to what was delivered (and it doesn't grow under 80%).
- **Warm start** (`warmstart`): the host remembers what each client address's
  path sustained (`%ProgramData%\rdpio\hyper-rates.json`, a week) and starts
  the next stream from there at 1.2x it (when that's under the usual 20 Mbps)
  — the tablet's relay address and its LAN one are remembered apart. While
  nothing pushes back it grows 6% a feedback window; an idle stream recovers
  only to the highest rate the path has carried. 30 s in, that ceiling and
  the slow path it set lift and the stream tunes as a fresh one would (a
  slow path from a real cut since stays): one bad start, Wi-Fi power save
  read as a queue, otherwise held a LAN laptop at 0.5-2 Mbps every stream
  that week. Logged as "warm start".
- **Frame rate follows the bitrate** (`fpsfollow`): with too few bits a pixel
  per frame (under 0.015; 2250x1590 at 60 fps below ~3.2 Mbps) the host
  encodes at half, then a third of the rate (never under 20 fps), with the
  encoder's rate scaled so each frame gets the bits; back up once the rate
  has held 3 s. Logged as "the frame rate follows the bitrate"; `enc_fps`.
  In office mode (`officefps`) it goes on to 15 and 10 fps: text over a 1 Mbps
  relay gets twice the bits a frame, and typing still sends the next picture
  at once.
- **Growth on a slow path** (`growcap`): after a cut for a standing queue, a
  slow keyframe or a delivery gap (or a warm start under 3 Mbps), for a
  minute the rate grows to at most twice what the path delivered over half a
  second in the last 20 s. An idle office stream on the relay otherwise crept
  0.5 → 11 Mbps (nothing pushes back while little is sent) and the next
  scroll queued for seconds; simulated, that scroll's p95 went 662 → 121 ms.
- **No gentle cuts under 3 Mbps** (`softslow`): the 7% cut for a queue 10 ms
  over the baseline fired on a relay's own jitter on nearly every frame and
  held a 1.2 Mbps relay at the 0.5 Mbps floor; under 3 Mbps only the hard
  (30 ms) and standing-queue rules cut.
- **Link probes on the LAN** (`linkprobe`): with the client on one of the
  host's own networks, a frame of 2 KB or more goes out unpaced once a
  second, flagged, in 8 packets at least (smaller ones if need be: any
  client reassembles them); the client times it first packet to last (only if it came
  on time: one held up comes out in a burst) and reports that rate. A queue
  the stream's own bytes couldn't have made on that link (4 Mbit/s for 100 ms
  is 1 ms of a 400 Mbit/s one) doesn't cut the rate or stop it growing — a
  Wi-Fi radio's delay bumps (two laptops on one LAN: RTT p95 18 ms, p99 53)
  had held a 2560x1440 stream at 0.5-4 Mbps. A queue over 30 ms two windows
  running is still cut, and a gap or standing queue resets the link to what
  it delivered. Far below the link the rate grows 6% a window. Simulated
  (`cargo test -p rdp-hyper lan_ -- --nocapture`): on Wi-Fi bumps, 1.7 → 56
  Mbps at 60 fps instead of 20; with something taking the Wi-Fi (600 → 20
  Mbit/s), video p95 1368 → 699 ms. On a link that has shown over twice
  what was sent, a delivery gap or a slow keyframe is the radio holding
  packets (or one lost), not the link's rate: neither cuts, and a keyframe
  cuts once at most. An idle stream there recovers toward half the link
  (6% a window), not a warm start's old ceiling: an office screen warm-started
  at 700 kbps sat at 0.5-4.5 Mbps (each scroll a smear) and now holds ~47
  (`a_slow_lan_stream_still_finds_the_link`). `link_mbps` in the perf line.
  Not over Tailscale: a relay hands packets over in bunches.
- **Probe trains** (`probetrain`): a probe goes out as a train of at least
  48 full-size packets, the frame's data then parity, and the client times
  the whole train (parity after the frame completed too), with its office
  receive nap off meanwhile. A few small packets timed first to last showed
  the radio's channel access and the client's 1-2 ms nap, not the link: an
  AX210 laptop's ~300 Mbit/s uplink read 1-6 Mbit/s in office mode (100-380
  in game mode's big frames), and the stream sat at 0.4 Mbps, 13 fps. The
  link is the most a train showed over 4 s, never under what was delivered;
  the padding (~0.5 Mbit/s) isn't counted as the stream's. While the stream
  carries under a twentieth of the link, a frame that would be mostly
  padding probes only every 5 s (`probeidle`), the link then the most of the
  last 4 readings (30 s at most), and after a cut's doubt 4 readings come a
  second apart first: an idle office stream's trains were a third of its
  packets. Simulated on a clean LAN, 13.1 → 11.2 packets a frame shown; on
  the laptop's uplink, padding 17% → 9% of the video, the rate within 2%,
  p95 the same.

- **A noisy path isn't a slow one** (`noisypath`): off the host's own
  network nothing measures the link, so every lost frame and every delay
  bump counted as the stream filling it, each a cut and 600 ms without
  growth. A laptop on Wi-Fi over Tailscale's direct route (67 ms there and
  back at best; echoes every 20 ms: 0.4% lost, over 30 ms late 0.8 times a
  second) sat at the 0.5 Mbit/s floor and 20 fps — 0.9 cuts a second in the
  host's log, as many at 0.3 Mbit/s as at 4, so not the stream's doing. With
  it, there:
  - a lost frame cuts only with a queue that has stayed, or once over a tenth
    are lost;
  - a queue cuts once it has stayed two feedback windows with each one's
    fastest frame late too (what a path held back comes in a bunch, its last
    frame prompt), once per 600 ms unless it has grown by half, and down to
    what the link delivers if that's less than three quarters;
  - the delivery gap holds what arrived against what was sent up to 300 ms
    earlier: a scroll's first frames are sent before they're reported, which
    read as a link carrying a third and cut an office stream to the floor at
    every scroll, on a clean path too;
  - a queue that stays put for 2 s through two cuts is the path grown longer
    (Tailscale's route changed), and becomes the baseline then, not 30 s on;
  - while under a third of what was sent arrives (150 ms), few frames go
    (drain mode), and a link that turns out to carry only a trickle is cut to
    that: a relay's drop from 6 Mbit/s to 0.8 has pictures back within 250 ms
    after 2.8 s (6.9 s before these rules; see `stallstays` below);
  - an idle stream recovers as far as the path has carried in the last two
    minutes, not to the resting rate.

  Simulated on that path, 10 Mbit/s assumed (`cargo test -p rdp-hyper
  a_noisy_path -- --nocapture`): a game 0.6 → 6.6 Mbit/s and 20 → 58 fps,
  pictures 121 → 154 ms late at p95 (the queue of a stream that uses its
  link); an office screen scrolled a second in five 0.5 → 8.5 Mbit/s and 10 →
  53 fps (50-59 from one run of the path's trouble to the next), 107 → 121
  ms; the same office screen on a clean path 0.9 → 9.6 Mbit/s. Packet by
  packet (`fecsim_wan_wifi`): 1.3 → 6.0 Mbit/s, 20 → 49 frames a second
  shown, and frozen 3.2% → 5.0% of the time (more than twice the frames meet
  the same fades). Where the old rules were right by accident
  it costs: on a 1 Mbit/s relay a scroll's first second is 163 ms late at
  p95, not 130.

The host's perf line names why the rate came down in each 5 s (`cuts=`:
`probe`, `gap`, `standing`, `drain`, `loss`, `queue`, `soft`), and with
`noisypath` what it didn't come down for (`spared=`: `loss`, `queue`,
`gap`), the moments next to nothing arrived (`stalls`), the longer paths
taken for the baseline (`rebased`) and the most the path carried lately
(`brink_kbps`, what `brink` climbs gently up to; 0 when nothing has been
carried for 2 s yet).
- **Clean-path parity** (`fecfloor`): after 10 s without loss, big non-key
  frames carry 2% parity instead of 5% (at least one parity packet a block
  still; keyframes keep theirs).
- **Interleaved blocks** (`interleave`): a frame of several FEC blocks (over
  64 packets: keyframes, big scrolls) goes a packet of each block in turn,
  data then parity, so packets lost back to back cost each block a few that
  its parity rebuilds, not one block all of them. Simulated packet by packet
  (`cargo test -p rdp-hyper fecsim -- --nocapture`), 1% lost in runs of 8
  and a keyframe every 5 s: keyframes lost 71 → 23 of ~430, resume to
  picture 56 → 27 ms, frames never shown 497 → 291, packets a frame shown
  18.5 → 17.3; the same elsewhere.
- **Repair parity** (`repairfec`): a repair (a frame coded from a long-term
  reference after a loss, the one that ends the client's freeze) carries at
  least half its size in parity, clean path or not: lost too, the picture
  stays frozen another request and round trip. Simulated, a game on Wi-Fi
  losing 1% in runs of 8: frozen 72.6 → 55.1 s in 32 min, frames never
  shown 7429 → 6639, packets +0.7%; office 1657 → 1554 ms.
- **Repairs that worked** (`repairok`): a third repair within a second
  brings a keyframe — unless the client has since decoded a kept frame newer
  than the last repair, which shows it took. The rule is for repairs that
  don't; on Wi-Fi losing a frame or two a second, each repaired, it sent a
  300 KB keyframe every second or so (`rdp_hyper::ltr`). Simulated, a game
  losing 1% in runs of 8: keyframes 386 → 67 in 32 min, bytes a frame -1.1%,
  frozen 55.1 → 52.3 s.
- **The reference a frozen client has** (`ltrkeep`): the slot holding the
  newest kept frame the client has confirmed is never the one refilled (the
  other is, once what's there has had 500 ms to be confirmed). By turns, a
  slot was refilled half a second after it was filled whatever the client had
  said — and a client frozen by a loss confirms nothing newer. Once its first
  repair or two didn't arrive (lost too, or slow: at 0.5 Mbit/s a repair
  takes longer to cross than the client waits to ask again) the host had
  nothing left it knew the client held, and answered with a keyframe: the
  biggest frame there is, most of a second of the link at that rate, on a
  path that had just lost a small one. The laptop over Tailscale got 77 in
  half an hour (and asked for 24 more). Simulated packet by packet on that
  path (`fecsim_wan_wifi`): keyframes after a loss 47 → 1 in 32 min at the
  floor, 75 → 2 at the rate `noisypath` reaches. The host's log line for
  one now says which it was (`why="no reference the client has"` or `"a
  third repair within a second"`).
- **One repair on its way** (`onerepair`): a repair still crossing absorbs
  the client's next requests for one, as a keyframe does (`onekey`), from a
  client that says which frame it has — for as long as the repair takes at
  the current rate (the link's, where it's measured) plus the queue on the
  path, 3 s at most, or until the client has it or has given up on it. A
  frozen client asks again every 100 ms or two round trips; behind a queue
  (a relay gone slow, a rate far over the link's) each request was another
  repair queued, and the third in a second a keyframe behind those, into a
  queue already dropping what it can't hold. Where a repair crosses in
  milliseconds nothing changes. `repairs_collapsed` in the perf line.
- **The last tenth, gently** (`brink`): off the host's network a link the
  stream can fill shows what it carries only by queueing. The rate climbed
  back into it at 2% a feedback window (half as much again every second),
  went a tenth over before the queue showed, was cut and climbed again:
  every 2 s a quarter second of pictures 50 ms late — in a game, a hitch
  each time. From nine tenths of the most the path carried over half a
  second lately (the last 20 s, 2 s back) to a tenth past it, a stream using
  its budget climbs 0.5% a window, and a gentle cut there holds the rate 3
  s, not 0.6. Under that it comes back as fast as ever; past it the path
  carries more than it did, and it's 2% again. Simulated, a game on a clean
  link (`cargo test -p rdp-hyper a_full_link -- --nocapture`), 5 / 10 / 50
  Mbit/s: the slowest tenth of pictures 120 → 85, 102 → 68 and 102 → 68 ms
  late, the median the same or a millisecond less, the rate within 5%
  either way; at 2 Mbit/s 143 → 124 ms, the median 84 → 89 (13% more rate:
  each frame takes longer to cross). On the noisy path the rate is 3-12%
  higher and pictures as prompt. Coming back faster than 2% after a cut was
  tried too: 4-7% more rate there for 2-4 ms more on the slowest tenth and
  a tenth more cuts — left out.
- **A stall that stays** (`stallstays`): the stall rule above measured what
  arrived against what's sent *now* — and frames are held back for a stall,
  so the next window read as a path keeping up. A link gone from 6 Mbit/s to
  0.8 (Tailscale's direct route to its relay) had the stall over in 100 ms,
  the full rate back on it for 200 more, and the cut left to the delivery
  gap's half second; and it was looked at for a cut once, 300 ms in, when
  the only frame through was the one already on the link as it slowed — its
  first packet prompt, which is what a frame is timed by. Now a stall stays
  for as long as under a third of what was being sent *as it began* arrives
  and no frame after the first through is prompt, and it's looked at until
  it's cut for. Simulated over ten such drops (`a_link_gone_to_a_fraction`):
  pictures within 250 ms again after 4.8 → 2.9 s, their mean lag in the 10 s
  after 769 → 253 ms. (`brink` is why it matters more: a rate that uses the
  link has more on its way when the link goes.) A link that only fades to a
  tenth or a fifth for 0.2-1.5 s is cut no more often for it.
- **Slow pacing** (`slowpace=1`, off by default): on a slow or queued link
  frames are paced at 1.2x the target instead of 2.5x, so they wait on the
  host rather than in front of the audio in the relay. Simulated: audio p95
  151 → 119 ms, video p95 216 → 325 ms.

Simulated on a 1 Mbps relay (`cargo test -p rdp-hyper relay_ -- --nocapture`):
a cold start's latency 10-30 s in went from ~20 s to ~0.1 s (29 keyframes
to 1); warm started, the first picture comes at 0.4 s instead of 2.7 s.

Host switches (`%PUBLIC%\rdpio-hyper-switches.txt`, `name=0` turns one off,
read live): `pathinfo`, `inputdup` and `burstok` (Windows client; the
latter keeps a draining decode backlog instead of dropping it for a keyframe,
as Android does: `rdp_hyper::backlog`), `fastreconnect`,
`keepmonitor`, `vbvcap`, `lowbppcap` (at low bits per pixel a game-mode
frame may take up to 0.2 bits a pixel, at most 100 ms of the link, instead
of two frames' worth), `presetfollow=1`, `introfresh=1` (the last two off
by default; see Latency notes), `standingq`, `drain`, `onekey`, `keyprobe`,
`gapcut`, `probetrain`, `warmstart` (read as a stream starts), `fpsfollow`, `officefps`,
`growcap`, `softslow`, `fecfloor`, `interleave`, `probeidle`, `repairfec`, `repairok`,
`noisypath`, `onerepair`, `brink`, `stallstays`, `ltrkeep` (the last read as a stream starts and as its encoder is rebuilt),
`gamesharpen` (game mode re-encodes a still screen sharper too, as office
mode does, under 0.05 bits a pixel a frame: 1440p60 under ~11 Mbps),
`pausehold` (a minimized client's stream holds its rate instead of drifting
up to resting, which restore then slammed to the floor),
`slowpace=1` (off by default), `battigpu` (read as a stream starts and as a stream would move; `0` forces the fastest GPU whatever Host GPU says; see On battery), `audiorate`, `opusfec`, `audiofirst` (read as a sender starts),
`catchup` — the last three also on a Windows client, from its own
`%PUBLIC%` file — `pauserelease` and `pausereleasedev` (see below). The Android app's are `debug.rdpio.inputdup` and
`debug.rdpio.fastreconnect` (see android.md).

Host power switches (same file, on by default):

- `clockbatt`: no GPU clock floor on battery (power source looked at every
  3 s); the floor cost ~6 W on a laptop for an encode that took 3-4 ms anyway.
- `pausequiet`: the client's window minimized 5 s, Wi-Fi streaming mode, the
  1 ms timer, MMCSS and the REALTIME GPU class let go until it's back; a
  paused stream sends nothing, yet those kept the laptop out of idle.
- `pausepoll`: while paused, the capture loop sleeps until woken (window
  back, keyframe, goodbye) or 500 ms, and the receive socket waits 100 ms
  not 10: ~120 of a paused stream's ~250 wake-ups a second were these.
- `displayretry`: `SetDisplayConfig` 5 (the desktop switching) is retried on
  the input desktop for up to 8 s (2 s for the layout's restore) before the
  host's own monitor is streamed; that fallback always ended in an error.

## Latency notes

- The host switches its monitor to the fastest refresh rate that's a whole
  multiple of the client's (240 Hz for a 120 Hz laptop, where the monitor has
  it) and back afterwards. A frame waits half a refresh on average to be
  composed and captured, so that's ~2 ms off every frame; the stream still
  runs at the client's rate, skipping every other frame evenly.
  `RDPIO_FAST_REFRESH=0` on the host keeps it at the client's rate.
- Without the rdpio Display driver, the host's monitor also takes the
  client's resolution for the stream when it offers it (1920x1080 for the
  Razer), else the closest: the mode that fills the client's screen best
  without being enlarged there, never more pixels than before and never at
  fewer frames. Fewer pixels to encode, and nothing scaled on the client.
  `RDPIO_MATCH_RESOLUTION=0` on the host keeps the resolution as it is.
- Each burst of a frame's packets goes to the kernel in one call (UDP
  segmentation offload; ~27% less send time for a keyframe on loopback),
  and the client takes the packets that queued up together in one call
  (receive coalescing). Where Windows or the adapter can't, they go one by
  one as before. Nothing changes on the wire.
- On NVIDIA GPUs the host drives the encoder (NVENC) directly rather than
  through Media Foundation: as fast (1.8 ms a 1440p frame), but a new bitrate
  takes effect at once, in place. Through Media Foundation a big change meant
  a new encoder: a ~30 ms stall and a keyframe, every 10-20 s in a live
  office session as the rate moved. Other GPUs, the "sharpest text" office
  option (Media Foundation's quality setting codes new text sharper than
  NVENC's own presets can) and `RDPIO_NVENC=0` on the host use Media
  Foundation.
- A lost frame is repaired without a keyframe where it can be: the host keeps
  a frame as a long-term reference every quarter second (two in turn), the
  client says which of those it decoded, and after a loss the host codes the
  next frame from the newest one the client has. That frame is normal-sized
  (a keyframe is several times bigger, so on a lossy link it's the one most
  likely lost again) and the picture is back after one round trip. With no
  confirmed reference, or a third repair within a second, it's a keyframe as
  before. `RDPIO_HYPER_LTR=0` on the host turns it off.
- On a slow link no frame may hold it for long: office mode lets one frame
  take a quarter second of the bitrate (a page of new text arrives sharp), but
  under 30 Mbps that shrinks with the bitrate — 8 ms of the link per Mbps, at
  least 100 ms (switch `vbvcap`). At 8 Mbps a 2250x1590 keyframe went from
  188 to 96 KB; at 1 Mbps the largest ordinary frame from 32 to 10 KB. (A
  keyframe of a screen full of text can't get much under ~45 KB at that size.)
  Two more host switches, off by default: `presetfollow` (a slower NVENC
  preset under 6 Mbps, back over 10 — measured no sharper, a few ms slower a
  frame) and `introfresh` (a loss with no confirmed reference repaired by a
  refresh spread over 30 frames instead of a keyframe, where a keyframe would
  hold the link over 200 ms — Microsoft's decoders show nothing after a gap
  until a keyframe, so it needs a client whose decoder carries on).
- Office mode re-sends a still picture for up to a second, each time
  sharper: the fast preset's text comes out at 33 dB, 45 dB half a second
  later and ~48 dB after a second, beyond the quality preset's 42 dB (which
  costs ~8 ms on every frame).
- No picture is coded finer than quantizer 12: past that, a still or nearly
  still screen's spare bitrate went on detail no one sees. Text after a
  second: 49.9 -> 47.9 dB (H.264), 51.8 -> 49.9 (HEVC), under one level of
  error; a desktop with a little motion 4.3 -> 1.0 Mbps. `RDPIO_NVENC_MINQP=n`
  on the host sets another floor (0: none).
- While a stream runs, the host's NVIDIA GPU is kept at 1500 MHz or more: on
  a quiet desktop it otherwise drops to its idle clocks, where a frame's
  encode takes several times longer (2-3 ms more latency). Only the service's
  agent (as SYSTEM, or the elevated logon task) can; the clocks are let go
  when the stream ends or pauses, and after a crash by the next agent.
  `RDPIO_GPU_CLOCK_FLOOR=MHz` on the host sets another floor (0: none).
- Frames leave from their own thread, paced on a high-resolution timer, data
  first and error correction right after — the next frame's capture and
  encode never wait on the network.
- A game that holds the GPU near 100% delays capture by roughly one of its own
  frames (Windows composites the desktop on the same GPU). Cap the game a few
  fps below the monitor's refresh rate for the lowest stream latency.
- Measured on an RTX 4080 SUPER host at 2560×1440, H.264: capture → decoded
  ≈ 3–4 ms median (encode ≈ 3.3 ms, pacing ≈ 0.15 ms on a clean link); HEVC
  adds ≈ 2 ms. Packet pacing is adaptive: tight on a clean path, spread out
  only when loss shows a Wi-Fi radio or router can't take bursts.
- HDR desktops are captured too (Windows converts them to SDR for the stream).

## On battery: the host on the integrated GPU

A hybrid laptop host (Razer Blade 15: Intel UHD 630 + RTX 2070 Max-Q) streaming
office work on battery drew 35-42 W, 25-32 W of it the NVIDIA GPU alone while
its encoder was 1-7% busy: the virtual monitor is rendered on it, captured on
it and encoded on it, so it never powers off. With it off the laptop should
draw ~10-14 W.

**Host GPU** (the launcher's This PC page, shown only on a laptop with an
integrated GPU beside a faster one; `"host_gpu"` in `hyper-host.json`, or
`--hyper-host-settings host_gpu=auto|fastest|power_saving`):

- *Auto* (the default): the integrated GPU on battery, the fastest plugged
  in — and a running stream follows the cable (below).
- *Fastest*: always the fastest GPU, as before there was a choice.
- *Power saving*: always the integrated GPU, plugged in too, wherever its
  encoder passes the trial (else the fastest, logged).

On a machine with one GPU (or two discrete ones) it has no effect: there's
nothing the discrete GPU could hand over to. The switch `battigpu=0` in
`%PUBLIC%dpio-hyper-switches.txt` overrides all three: the fastest GPU,
and nothing moves mid-stream.

**What changes on the integrated GPU** (it's used only when the laptop has
one with a hardware H.264 encoder; plugged in under Auto, nothing changes):

- *Render adapter.* The virtual monitor is added with the integrated GPU as
  its render adapter (`IddCxAdapterSetRenderAdapter`, already in the driver)
  instead of the fastest GPU (`hyper_direct.rs`, `host_battery.rs`).
- *Capture.* Follows by itself: the capture opens on the adapter the
  monitor's output is on, and the driver shares its frames from there.
- *Encoder.* Follows the capture's device: NVENC isn't tried on a non-NVIDIA
  device, and Media Foundation's encoder is asked for *by GPU*
  (`MFTEnum2` with `MFT_ENUM_ADAPTER_LUID`). The plain list carries no GPU
  on its entries, so before this the fastest GPU's encoder was taken — and
  NVIDIA's encoder handed an Intel device fails with E_UNEXPECTED, which is
  how every stream on the Intel GPU ended at once before the monitor was
  moved to the fastest GPU. On the fastest GPU the plain list is used as
  before.
- *Codec and rate.* H.264, at most 60 fps (the offer says so; a client
  without H.264 stays on the fastest GPU).
- *A trial first.* Once per agent, the integrated encoder codes three 1080p
  frames of text before a stream is put on it; a failure (or a frame over
  50 ms) keeps every stream on the fastest GPU. The choice and why are logged
  at each sign-in ("the virtual monitor renders and encodes on the
  integrated GPU" / "the integrated GPU is wanted, but staying on the
  fastest GPU", with the setting and the power source).

**Measured** on the UHD 630 through the host's own encoder (`cargo run
--release -p rdp-gpu --example igpu_probe`; synthetic scrolling text, 1 ms
timer), per frame, p50:

| | 2560x1440 | 1920x1080 |
|---|---|---|
| Quick Sync H.264, fast | 8.0 ms (BGRA in: 8.5) | 6-7 ms |
| Quick Sync H.264, office quality | 9-17 ms | 7-9 ms |
| Intel HEVC, fast | fails on the first frame (E_FAIL) | fails |
| Intel HEVC, office quality | 54 ms | 34-37 ms |
| NVENC HEVC (for comparison) | 3.6 ms | |

So H.264 only, and 1440p60 holds (8 ms of a 16.7 ms frame): no resolution cap.
Quick Sync refuses 240 fps outright (MF_E_INVALIDMEDIATYPE), hence the 60 fps
cap, which also saves the frames nobody needs on battery (the stream measured
on battery delivered 9 fps median).

**A power change mid-stream** (Auto only) moves the stream by reconnecting
it. The stream's loop looks at the power source once a second
(`host_battery::move_due`); once the new source has held for 10 s — a cable
wiggled or a dock dropping for a moment doesn't bounce the stream — the host
logs "the power source changed and held: moving the stream to the other
GPU", ends the stream with `Control::Reconnect` (as for a service restart)
and keeps the console unlocked for the client's new sign-in, which decides
the GPU, codec and rate again: unplugged, H.264 at up to 60 fps on the
integrated GPU; plugged in, the fastest GPU's codec (HEVC/AV1) and the
client's full rate. One move a stream: the watch is gone once it fires and
the new stream starts a fresh 10 s. A move to the integrated GPU happens only
where the new sign-in would land there (the client decodes H.264, the stream
fits 4096 a side, the encoder passes its trial), else the stream stays and
says why — no reconnect every 10 s for nothing.

Why a reconnect, not a move in place: the driver sets the render adapter only
as it adds a monitor, so either way the virtual monitor is replaced and the
pipeline reopened; but the codec changes with the GPU too (Intel's HEVC
fails, NVIDIA's H.264 is the lesser choice there), and the protocol agrees a
codec only at sign-in — neither client can switch decoders mid-stream, and an
in-place change would need a new message every client understands. Every
client already reconnects at once on `Reconnect` (250 ms, then sign-in), and
the sign-in path is the one every stream takes. The Windows client shows
"Reconnecting..." meanwhile (not "connection lost").

The gap the user sees, estimated from the logged steps (not yet timed end to
end on battery): the client's 250 ms wait and sign-in (a few round trips),
the old virtual monitor removed (~0.8 s, the host's layout put back on the
way), the new one added on the other GPU and streaming (~1.1 s; 0.9-1.9 s
logged) and scaled (~0.4 s), the pipeline opened and a keyframe (~0.1 s):
about 2.5-3 s of frozen picture, windows on the virtual monitor moving to the
host's own screens and back as on a reconnect at a new size. The first move
to the integrated GPU in an agent's life also runs its encoder trial (a few
hundred ms) before the stream ends. Adding the new monitor with
`RDPIO_DISPLAY_FLAG_REPLACE` before the old is removed would save the removal
and the window shuffle; not done yet, since the old monitor's removal removes
every monitor of ours.

A monitor kept for a quick reconnect (`keepmonitor`) is kept across a move
too, but it's streamed again only when made for the same render GPU (as well
as the size, rate and scale): so it's reused only if the power source flips
back before the client is in, and a reconnect after a power change always
gets a monitor on the right GPU.

**Risks.**

- The discrete GPU powering off is expected, not yet measured: anything else
  that touches it keeps it on. The clock floor (`GpuClockFloor`) talks to
  the NVIDIA driver while a stream runs and must not on battery; polling
  `nvidia-smi` to measure wakes it too (watch the battery draw instead).
- Quick Sync shares the integrated GPU with the desktop's composition; a
  heavy desktop on it may lengthen encodes beyond the synthetic numbers.
- A game on the host still renders on the NVIDIA GPU; its frames are then
  copied across to the integrated GPU's monitor (Windows does it), costing
  latency and keeping the dGPU on — expected, and that's plugged-in use.
- Intel's encoder differs from NVENC: no in-place bitrate changes (a big
  move rebuilds it: ~30 ms and a keyframe), long-term references as Media
  Foundation offers them.
- Windows reports the integrated GPU as most frugal and not fastest; the
  host also requires it to have under 512 MB of its own memory. A machine
  where that guess is wrong stays on the fastest GPU (`battigpu=0` forces it).
- A move mid-stream costs ~2.5-3 s of picture each time the cable goes in or
  out for more than 10 s; Fastest or Power saving avoid it.
- On the open-source Virtual Display Driver (the fallback) the render GPU
  can't be chosen, so the integrated GPU only changes the codec and rate
  there, and a move only reconnects.

## Updates and versions

Devices don't need to run the same rdpio.

- **The host updates itself.** The Hyper service looks for a new release on
  GitHub every 6 hours and installs it between streams (never during one).
  It restarts on the new version within seconds. To turn this off, or to
  follow nightly builds, use the switches under This PC → Updates.
- **The host updates the devices that connect to it.** A device signing in
  with an older rdpio gets the host's copy, sent over the same encrypted
  connection:
  - When the two can still stream to each other, the copy downloads in the
    background at about 1 MB/s while you play, and installs when you close
    the window.
  - When they can't (no Hyper protocol in common), the device shows "updating
    this PC N%", installs the copy, and opens the same connection again on
    the new version. This takes a few seconds on a LAN.
- **The launcher checks GitHub when it opens** and shows a banner when a
  newer release is out. Click **Update now** to install it; rdpio then
  reopens. All of this is in Settings → Updates:
  - Check for updates automatically.
  - Update from the PCs I connect to.
  - Releases or Nightly.

  `RDPIO_NO_UPDATE=1` turns updating off for one run.
- **Updates are signed.** Each release carries `rdpio.exe.update`: the
  version, the build, the protocol range, and the exe's SHA-256, signed with
  rdpio's release key (Ed25519). rdpio installs an update only if all of
  these hold:
  - the release key signed it;
  - the exe matches the manifest;
  - it is newer than what's running.

  So no host, network or mirror can hand a device anything else, or roll it
  back to an older version. Builds you make yourself have no signature, so
  they neither offer nor accept updates.
- **The protocol rule.** Sign-in exchanges each side's rdpio version and the
  range of Hyper protocol versions it speaks, and settles on the highest one
  both share. The sign-in format and the update transfer never change, so
  any two builds from protocol 4 on can always reach each other to update.
  When the stream protocol changes:
  - the newer build keeps speaking the previous version
    (`MIN_VERSION = VERSION - 1`), so the host and devices can update in
    either order;
  - anything older gets updated as above.

Releases: push a tag `vX.Y.Z` that matches `version` in `Cargo.toml`. CI
builds, signs (repository secret `RDPIO_SIGNING_KEY`, a base64 Ed25519 seed)
and publishes `rdpio.exe` and `rdpio.exe.update` beside the zip. Every push
to `main` refreshes the nightly the same way. To sign a local build by hand
(the key in `%USERPROFILE%\.rdpio\release-signing.key`), run
`rdpio.exe --release-sign rdpio.exe` with that same exe.

## Security

- The Hyper password never crosses the network: sign-in is SPAKE2 (a
  password-authenticated key exchange), so a captured sign-in can't be
  brute-forced offline. Five wrong guesses lock the source address out, for
  longer each time; an address gets at most two sign-ins in flight at once.
- The session key is bound to everything both sides said during sign-in, so
  someone on the path who alters the client's request or the host's offer
  just breaks the sign-in.
- Every session gets a fresh AES-256-GCM key; replayed packets are dropped.
- The host stores only a hash of the password, readable by SYSTEM and
  Administrators.
- If the agent crashes mid-stream, the next one restores the audio devices and
  display layout and locks the console.
- When a client leaves, the host locks the console as the signed-in user and
  checks that it took; if it didn't, it disconnects the session instead (the
  sign-in screen shows either way). The log says which.
- Sign-in starts with an address cookie: a hello from a spoofed address gets
  nothing but a cookie, so it can't cost the host work or lock you out.
- The service install allows services to raise Ctrl+Alt+Del (the
  `SoftwareSASGeneration` policy), which Ctrl+Alt+End needs.
- Updates install only when rdpio's release key signed them (see Updates and
  versions above), whoever passed them along.

## Logs

- Host: `C:\ProgramData\rdpio\hyper-service.log`, `hyper-agent.log` (direct
  mode), `hyper-host.log` (RDP handoff's logon task)
- Client: `--log-file <path>`; a `hyper` perf line every second.

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| "no answer from a Hyper host" | Service not installed/running, UDP 47998 blocked, or an older rdpio on one side. |
| "the host runs a different rdpio version" | Install the same rdpio on both PCs (then re-run the host install). |
| "wrong Hyper password" | Re-run (or Connect again in the launcher); the saved one is cleared, so it asks. |
| "refusing sign-ins … try again in N s" | Too many wrong passwords from this address. |
| "decoding on the CPU", "No GPU video decoder" | The client's GPU driver is missing — install it (the stream still works, on the CPU). |
| Choppy under heavy GPU load | Cap the game's frame rate (see Latency notes). |
