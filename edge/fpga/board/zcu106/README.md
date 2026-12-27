# board/zcu106: the Vivado checks

Phase 1 of [docs/FPGA-PLAN-edge.md](../../../../docs/FPGA-PLAN-edge.md) ends with a check in Vivado of
the transceiver clocks (decision 19). This folder holds that check, and a second one that builds each
primitive of `rtl/prim` on the ZCU106's part. Neither needs the board: they run Vivado alone, on any
Linux computer, and write reports.

**One script does everything:** `runpod.sh` installs the packages, downloads and installs Vivado, and
runs both checks on a RunPod pod. The manual steps at the end of this file are only for when the
script cannot be used.

## Run it

1. **Create the pod.** In the RunPod console, create a 200 GB network volume, then a CPU pod with
   16 vCPUs, at least 32 GB of memory, an **Ubuntu 22.04** template, and the volume mounted at
   `/workspace`. Add your SSH public key under **Settings**. The pod's **Connect** button shows its
   address and port, called `IP` and `PORT` below. Details:
   [step 1 of the manual steps](#1-create-the-storage-and-the-pod).
2. **Get the repository onto the pod**, from a terminal on the pod:
   ```sh
   cd /workspace && git clone -b fpga https://github.com/pacifai/cds_link.git
   ```
   Use a GitHub token with read access to the repository as the password. If `git` is missing:
   `apt-get update && apt-get install -y git`. To copy your own working
   tree instead, see [step 4](#4-get-the-repository).
3. **Run the script:**
   ```sh
   bash /workspace/cds_link/edge/fpga/board/zcu106/runpod.sh
   ```
   It asks for AMD's installer link (or finds the installer in `/workspace`), your AMD sign-in, and the
   product: choose **Vivado**, then **Vivado ML Standard**. These are the only questions. It then
   installs Vivado with only the Zynq UltraScale+ MPSoC devices (about an hour) and runs the checks
   (30 to 90 minutes), inside a `tmux` session so that a dropped connection does not stop it. Run the
   same command again at any time: it carries on from wherever things stand.
   `bash …/runpod.sh status` shows how far it has got.
4. **Copy the reports off the pod.** At the end, the script prints the `scp` command that copies
   `phase1_reports.tgz` to your computer. Then stop the pod. The volume keeps Vivado for the next run
   and costs a little while it is kept; delete it if you will not use Vivado again soon.

**Which Vivado.** Use **2025.2** (on AMD's download page, under "Vivado Archive"). It is the last
release whose free edition needs no license file. From 2026.1, Vivado starts only with a license file,
even for the free **Basic** tier, which covers the ZU7EV. The license is node-locked to the pod's
network (MAC) address, so a new pod needs a new one. With 2026.1 or later, `runpod.sh` stops before the
checks and explains what to do:

1. `bash runpod.sh hostid` prints the host ID.
2. Generate a "Vivado Basic Tier License" for that host ID at
   https://account.amd.com/en/forms/license/license-form.html.
3. Put the `.lic` file in `/workspace` and run the script again. (By hand, set
   `XILINXD_LICENSE_FILE` to the file before running Vivado.)

**What `runpod.sh` handles:**

| Problem | What `runpod.sh` does |
| --- | --- |
| A download link typed into the shell is cut at its `&` | It reads the link at a prompt, where the shell does not see it |
| The full image (`.tar`, over 100 GB) instead of the web installer | It refuses `.tar` links and any installer over 5 GB |
| An expired link saves an error page | It checks the installer's own checksums before using it |
| `tar` cannot give files to AMD's build account in a container ("Cannot change ownership") | It unpacks with `--no-same-owner`, through `TAR_OPTIONS`, for the installer's own `tar` too |
| Ubuntu 24.04 has no `libtinfo5` | It links the version 6 libraries under the old names |
| A pod with no volume loses Vivado when it stops | It warns before installing |
| Vivado 2026.1 "cannot be launched because a valid license was not found" | It uses a `.lic` file in `/workspace`; without one, it stops before the checks (see "Which Vivado") |
| Vivado aborts a second after starting: "realloc(): invalid pointer", "Abnormal program termination (6)" | See below |

The last problem: Vivado's license library lists devices through `libudev`, which aborts inside a
container (systemd issue 19733). `udev_stub.py` builds a stand-in `libudev.so.1` in
`/workspace/udev_stub/` that finds nothing, with the symbol versions that Vivado's binaries ask for
(read with `objdump`). The stand-in is preloaded, and the system's `libudev.so.1` is pointed at it,
because a preload alone does not reach the license library. `bash runpod.sh udev-restore` points it
back.

## The files

| File | What it does |
| --- | --- |
| `runpod.sh` | Everything above in one command. `status` shows progress, `hostid` prints the host ID for a license, `udev-restore` undoes the `libudev` stand-in |
| `run.sh` | Runs the two clock checks, then the primitives, and packs the reports into `phase1_reports.tgz` |
| `clock_check.tcl` | The clock check (below) |
| `synth_prims.tcl` | Synthesizes, places and routes each primitive on its own, with its clock at 62.5 MHz, and reports the resources it uses and the clock rate it reaches |
| `udev_stub.py` | Builds the stand-in `libudev.so.1` that Vivado needs in a container |

`clock_check.tcl` builds two GTH channels at 1.25 Gb/s, one per diode: one with only its transmitter
powered, one with only its receiver. A stand-in for the transmit diode runs on the transmitter's clock.
A stand-in for the receive diode runs on a free-running clock, and takes one bit from the recovered
clock through a synchronizer. It has three variants:

- `same_quad` (default): both channels on the SFP+ cages, in quad 225.
- `split_quad` (default): the receive channel in quad 226.
- `simplex`: asks for each core as a transmitter alone or a receiver alone. Vivado 2026.1 refuses it.

## What the check answers

- **Can the transmit diode run on the transmitter's own clock?** `summary.txt` names the clock of
  each stand-in. The transmit stand-in should be on the transmitter's user clock (`TXOUTCLK`,
  62.5 MHz), with no crossing.
- **Is there exactly one crossing, in the receive diode?** `cdc.txt` and `clock_interaction.txt`
  should show one path between clocks: from the recovered clock into the synchronizer.
- **What do the two channels share?** `gt_sites.txt` lists every transceiver cell, where it is
  placed, and which reference-clock pins each channel uses. With the CPLL there should be no
  `GTHE4_COMMON`; if there is one, the channels share a quad PLL. Comparing the `same_quad` and
  `split_quad` runs answers the fencing question in the plan's open questions.
- **What clock rate?** 62.5 MHz, if the wizard accepts 16-bit user data at 1.25 Gb/s.
- **Does the wizard have a transmitter-only or receiver-only setting?** Not a usable one. Its
  `GT_DIRECTION` lists `RX`, `BOTH` and `TX`, but the `simplex` variant, which asks for `TX`, is
  refused: "GT_DIRECTION must be set to BOTH". So the unused half of each channel is powered down.
  `ip_gt_*_config.txt` lists every setting of each core, and the `.veo` files list their ports.

## Results (Vivado 2026.1, 2026-12-22)

- `same_quad` and `split_quad` both place, route and meet timing: worst setup slack 13.9 ns of 16 ns,
  no hold failure.
- The transmitter's user clock and the recovered clock are 62.5 MHz. Each channel uses its CPLL. There
  is no `GTHE4_COMMON`, so two channels in one quad share only the reference clock.
- The one crossing outside the wizard's own wrapper is the stand-in's synchronizer. The wrapper has
  crossings of its own (reset sequence, CPLL calibration) on a free-running clock that the wizard
  limits to 62.5 MHz. The transmit diode's channel therefore needs that clock too.
- The wizard checks the transmitter and receiver settings against each other: they must be set in one
  command, and with a QPLL two cores cannot share a quad.
- Each primitive meets 62.5 MHz on its own (`reports/prims/summary.md`). The slowest, Poly1305, would
  reach 120 MHz. `rs_decode` at K = 16 is the largest, at 15,662 LUTs. `ram` at 4,096 words is one
  UltraRAM.
- `simplex` stops in the wizard, as above, before anything is built.

The pins and sites are those of UG1244, as published ZCU106 designs use them. SFP0 is
`GTHE4_CHANNEL_X0Y10` and SFP1 is `X0Y11`, both in quad 225. Their default reference clock is the Si570
at 156.25 MHz on quad 226's `MGTREFCLK1` (pins U10 and U9).

## If a step fails

- **A wizard setting is refused.** `clock_check.tcl` logs each refused setting in `summary.txt` and
  continues with the wizard's own value. If the build then fails, `reports/clock_check_*.log` and
  `ip_gt_*_config.txt` show the names and values the wizard accepts, so the script can be corrected.
- **A port is missing.** The script stops and names the port. The wizard's port list is
  `reports/clock_check_*/gt_*.veo`.
- **A primitive fails.** `synth_prims.tcl` reports it in `summary.md` and builds the rest.
  `reports/synth_prims.log` has the error.

In every case, `phase1_reports.tgz` holds the logs and reports needed to find the cause. Copy it off
the pod unchanged.

## What runpod.sh does, step by step, if you need to do it by hand

By hand, these steps take about two hours, most of it installing Vivado.

### 1. Create the storage and the pod

1. In the RunPod console, under **Storage**, create a **network volume** of 200 GB in a data center
   that offers CPU pods. Vivado is installed on it once and kept between pods.
2. Under **Pods**, deploy a **CPU pod** (Vivado uses no GPU) with:
   - 16 vCPUs and at least 32 GB of memory. Synthesis of this part needs 16 GB; 32 leaves room.
   - The network volume, mounted at `/workspace`.
   - A template based on **Ubuntu 22.04**, such as RunPod's Ubuntu base image. Ubuntu 24.04 lacks
     `libtinfo5`, which Vivado's tools still load.
3. In **Settings**, add your SSH public key. After the pod starts, its **Connect** button shows the
   SSH command, with the address (`IP`) and port (`PORT`).

Everything outside `/workspace` is lost when the pod stops, including the packages of step 2. The
setup script is therefore kept on the volume and run again after each start.

### 2. Install the packages

On the pod (SSH, or the web terminal):

```sh
cat > /workspace/setup.sh <<'EOF'
#!/bin/sh
# Run after each start of the pod: the packages Vivado needs, and its environment.
apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install -y \
    locales libtinfo5 libncurses5 libx11-6 libxext6 libxrender1 libxtst6 libxi6 \
    libfreetype6 fontconfig make git tmux rsync python3
locale-gen en_US.UTF-8
EOF
sh /workspace/setup.sh
export LANG=en_US.UTF-8 LC_ALL=en_US.UTF-8
grep VERSION= /etc/os-release      # should say 22.04
df -h /workspace                   # should show about 200 GB free
```

### 3. Install Vivado

1. On your computer, sign in at AMD's download page. For the release chosen under "Which Vivado",
   download the **AMD Unified Installer for FPGAs & Adaptive SoCs: Linux Self Extracting Web
   Installer** (a `.bin` file of about 300 MB), not the full image (TAR). AMD asks for your name and
   address once, for export control.
2. Copy it to the pod:
   ```sh
   scp -P PORT ~/Downloads/FPGAs_AdaptiveSoCs_Unified_*_Lin64.bin root@IP:/workspace/
   ```
   Or download it on the pod, with the link in single quotes because it contains `&`:
   `wget -O /workspace/vivado_installer.bin 'LINK'`.
3. On the pod, unpack it and sign in with your AMD account. `TAR_OPTIONS=--no-same-owner` is needed in
   a container (see the problems table):
   ```sh
   cd /workspace
   chmod +x FPGAs_AdaptiveSoCs_Unified_*_Lin64.bin
   TAR_OPTIONS=--no-same-owner ./FPGAs_AdaptiveSoCs_Unified_*_Lin64.bin --keep --noexec --target /workspace/installer
   cd /workspace/installer
   ./xsetup -b AuthTokenGen           # asks for your AMD e-mail and password
   ./xsetup -b ConfigGen              # choose: Vivado, then Vivado ML Standard
   ```
4. `ConfigGen` writes `~/.Xilinx/install_config.txt`. Edit it, for example with `nano`:
   - `Destination=/workspace/Xilinx`
   - In the `Modules=` line, set `Zynq UltraScale+ MPSoC:1` and every other device family to `:0`.
     Also set `DocNav` and any `Kria`, `Versal` or `Vitis` entries to `:0`. This keeps the download to
     about 40 GB instead of more than 100.
5. Install, which takes about an hour:
   ```sh
   TAR_OPTIONS=--no-same-owner ./xsetup -b Install -a XilinxEULA,3rdPartyEULA -c ~/.Xilinx/install_config.txt
   ```
6. Check it. Vivado 2025.1 and later install `settings64.sh` in `Xilinx/<version>/Vivado/`; earlier
   versions in `Xilinx/Vivado/<version>/`.
   ```sh
   source /workspace/Xilinx/*/Vivado/settings64.sh
   vivado -version
   ```

For 2026.1 or later, get a license file first (see "Which Vivado").

### 4. Get the repository

Clone the `fpga` branch as in [Run it](#run-it), or copy your working tree from your computer, which
also takes any changes not yet pushed:

```sh
rsync -a -e "ssh -p PORT" --exclude 'sim/obj' --exclude '*.xcodeproj' --exclude 'test-logs' \
    PATH/TO/cds_link/ root@IP:/workspace/cds_link/
```

### 5. Run the checks

Inside `tmux`, so that they keep going if the terminal disconnects:

```sh
tmux new -s vivado
export LANG=en_US.UTF-8 LC_ALL=en_US.UTF-8
source /workspace/Xilinx/*/Vivado/settings64.sh
cd /workspace/cds_link/edge/fpga/board/zcu106
sh run.sh
```

`Ctrl-b d` leaves `tmux` with the run going; `tmux attach -t vivado` returns to it. At the end, `run.sh`
prints one line per step, `ok` or `FAILED`, and the path of `phase1_reports.tgz`.

`sh run.sh clock` runs only the clock checks, and `sh run.sh prims rs_decode` only one primitive.
`sh run.sh simplex` tries the refused variant again, for a later Vivado.

### 6. Copy the reports off the pod

On your computer:

```sh
scp -P PORT root@IP:/workspace/cds_link/edge/fpga/board/zcu106/phase1_reports.tgz ~/Downloads/
```
