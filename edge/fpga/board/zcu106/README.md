# board/zcu106: the Phase 1 Vivado checks

Phase 1 of [docs/FPGA-PLAN-edge.md](../../../../docs/FPGA-PLAN-edge.md) ends with a check in Vivado of
the transceiver clocks (decision 19). This folder holds that check, and a second one that builds each
primitive of `rtl/prim` on the ZCU106's part. Neither needs the board: they run Vivado alone, on any
Linux computer, and write reports.

| File | What it does |
| --- | --- |
| `clock_check.tcl` | Two GTH channels at 1.25 Gb/s, one per diode: one with only its transmitter powered, one with only its receiver. A stand-in for the transmit diode runs on the transmitter's clock; a stand-in for the receive diode runs on a free-running clock and takes one bit from the recovered clock through a synchronizer. Two variants: both channels on the SFP cages (quad 225), or the receive channel in quad 226 |
| `synth_prims.tcl` | Each primitive synthesized, placed and routed on its own, with its clock at 62.5 MHz: the resources it uses and the clock rate it reaches |
| `run.sh` | Runs the two clock checks and then the primitives, and packs the reports into `phase1_reports.tgz` |
| `runpod.sh` | Steps 2, 3 and 5 below in three commands: `setup`, `install FILE.bin` and `run` (in `tmux`); `status` shows progress |

## What the check answers

- **Can the transmit diode run on the transmitter's own clock?** `summary.txt` names the clock of
  each stand-in. The transmit stand-in should be on the transmitter's user clock (`TXOUTCLK`, 62.5 MHz),
  with no crossing.
- **Is there exactly one crossing, in the receive diode?** `cdc.txt` and `clock_interaction.txt`
  should show one path between clocks: from the recovered clock into the synchronizer.
- **What do the two channels share?** `gt_sites.txt` lists every transceiver cell and where it is
  placed, and which reference-clock pins each channel uses. With the CPLL there should be no
  `GTHE4_COMMON`; if there is one, the channels share a quad PLL. Comparing the `same_quad` and
  `split_quad` runs answers the fencing question in the plan's open questions.
- **What clock rate?** 62.5 MHz, if the wizard accepts 16-bit user data at 1.25 Gb/s.
- **Does the wizard have a transmitter-only or receiver-only setting?** `ip_gt_*_config.txt` lists
  every setting and the values each can take.

The pins and sites come from UG1244 as published ZCU106 designs use them: SFP0 is
`GTHE4_CHANNEL_X0Y10` and SFP1 is `X0Y11`, both in quad 225. Their default reference clock is the Si570
at 156.25 MHz on quad 226's `MGTREFCLK1` (pins U10 and U9).

## Running it on RunPod

In short, with `runpod.sh` (the tarball `cds_link_phase1.tgz` holds this folder, the RTL, and a copy of
`runpod.sh` at its top):

```sh
bash runpod.sh setup                    # after every start of the pod
bash runpod.sh install /workspace/FPGAs_AdaptiveSoCs_Unified_*_Lin64.bin   # once: AMD sign-in, then
                                        # choose Vivado and Vivado ML Standard; the rest is automatic
bash runpod.sh run                      # in tmux; bash runpod.sh status to follow it
```

The steps below explain what these do, and how to do each by hand.

This takes about two hours, most of it installing Vivado. The checks themselves take 30 to 90 minutes.

### 1. Create the storage and the pod

1. In the RunPod console, under **Storage**, create a **network volume** of 200 GB in a data centre
   that offers CPU pods. Vivado is installed on it once and kept between pods.
2. Under **Pods**, deploy a **CPU pod**. Vivado uses no GPU. Choose:
   - 16 vCPUs and at least 32 GB of memory. Synthesis of this part needs 16 GB; 32 leaves room.
   - The network volume from step 1, mounted at `/workspace`.
   - A template based on **Ubuntu 22.04**, such as RunPod's Ubuntu base image. Ubuntu 24.04 lacks
     `libtinfo5`, which Vivado's tools still load.
3. In **Settings**, add your SSH public key, so you can copy files to and from the pod. After the pod
   starts, its **Connect** button shows the SSH command, with an address and a port. These steps
   call them `IP` and `PORT`.

Everything outside `/workspace` is lost when the pod stops. That includes the packages from step 2,
so the setup script below is kept on the volume and run again after each start.

### 2. Install the packages

Open a terminal on the pod (SSH, or the web terminal), then:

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

1. On your Mac, sign in at AMD's download page and download the latest **AMD Unified Installer for
   FPGAs & Adaptive SoCs: Linux Self Extracting Web Installer** (a `.bin` file of about 300 MB). AMD
   asks for your name and address once, for export control.
2. Copy it to the pod:
   ```sh
   scp -P PORT ~/Downloads/FPGAs_AdaptiveSoCs_Unified_*_Lin64.bin root@IP:/workspace/
   ```
3. On the pod, unpack it and sign in with your AMD account:
   ```sh
   cd /workspace
   chmod +x FPGAs_AdaptiveSoCs_Unified_*_Lin64.bin
   ./FPGAs_AdaptiveSoCs_Unified_*_Lin64.bin --keep --noexec --target /workspace/installer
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
   ./xsetup -b Install -a XilinxEULA,3rdPartyEULA -c ~/.Xilinx/install_config.txt
   ```
6. Check it:
   ```sh
   source /workspace/Xilinx/Vivado/*/settings64.sh
   vivado -version
   ```

The free ML Standard edition covers the ZU7EV, so no licence file is needed.

### 4. Get the repository

Either clone the `fpga` branch, using a GitHub token with read access to the repository as the password:

```sh
cd /workspace && git clone -b fpga https://github.com/pacifai/cds_link.git
```

or copy it from the Mac, which also takes any changes not yet pushed:

```sh
rsync -a -e "ssh -p PORT" --exclude 'sim/obj' --exclude '*.xcodeproj' --exclude 'test-logs' \
    ~/Documents/githubs/cds_link/ root@IP:/workspace/cds_link/
```

### 5. Run the checks

Run them inside `tmux`, so that they keep going if the terminal disconnects:

```sh
tmux new -s vivado
export LANG=en_US.UTF-8 LC_ALL=en_US.UTF-8
source /workspace/Xilinx/Vivado/*/settings64.sh
cd /workspace/cds_link/edge/fpga/board/zcu106
sh run.sh
```

`Ctrl-b d` leaves `tmux` with the run going; `tmux attach -t vivado` returns to it. At the end, `run.sh`
prints one line per step, `ok` or `FAILED`, and the path of `phase1_reports.tgz`.

`sh run.sh clock` runs only the clock checks, and `sh run.sh prims rs_decode` only one primitive.

### 6. Send back the reports

On the Mac:

```sh
scp -P PORT root@IP:/workspace/cds_link/edge/fpga/board/zcu106/phase1_reports.tgz ~/Downloads/
```

Then stop the pod. The volume keeps Vivado for the next run, and costs a little while it is kept;
delete it when Phase 1 is settled if you will not use Vivado again soon.

## If a step fails

- **A wizard setting is refused.** `clock_check.tcl` logs each refused setting in `summary.txt` and
  continues with the wizard's own value. If the build then fails, `reports/clock_check_*.log` and
  `ip_gt_*_config.txt` show the names and values the wizard accepts, so the script can be corrected.
- **A port is missing.** The script stops and names the port; the wizard's port list is
  `reports/clock_check_*/gt_*.veo`.
- **A primitive fails.** `synth_prims.tcl` reports it in `summary.md` and builds the rest;
  `reports/synth_prims.log` has the error.

In every case, send back `phase1_reports.tgz` as it is.
