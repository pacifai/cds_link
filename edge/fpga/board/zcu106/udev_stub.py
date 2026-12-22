#!/usr/bin/env python3
"""udev_stub.py -- build a stand-in libudev.so.1 for Vivado in a container.

    python3 udev_stub.py VIVADO_ROOT OUT_DIR

Vivado's licence library (libXil_lmgr11.so, FlexNet) lists the machine's devices through libudev.
Inside a Docker container, such as a RunPod pod, libudev's udev_enumerate_scan_devices aborts:
"realloc(): invalid pointer", then "Abnormal program termination (6)" (systemd issue 19733).

The stand-in answers every libudev call with "nothing found": constructors return NULL, lists are
empty, file descriptors are -1.  It impersonates the real library fully, which a preload alone does
not: its SONAME is libudev.so.1, and each function carries the symbol version (LIBUDEV_183 and so on)
that Vivado's binaries ask for.  Those functions and versions are read from Vivado's own binaries with
objdump, so a function the list below does not know is still defined (returning 0).

Writes OUT_DIR/udev_stub.c, OUT_DIR/udev_stub.map and OUT_DIR/libudev.so.1; prints what it found.
"""

import os
import re
import subprocess
import sys

# Functions whose result matters: their stand-in bodies.  Any other libudev function Vivado uses
# returns 0 (NULL), through `long NAME(void)`, which the x86-64 calling convention allows.
KNOWN = {
    "udev_new": "void *udev_new(void) { return NULL; }",
    "udev_ref": "void *udev_ref(void *u) { return u; }",
    "udev_unref": "void *udev_unref(void *u) { (void)u; return NULL; }",
    "udev_enumerate_new": "void *udev_enumerate_new(void *u) { (void)u; return NULL; }",
    "udev_enumerate_ref": "void *udev_enumerate_ref(void *e) { return e; }",
    "udev_enumerate_unref": "void *udev_enumerate_unref(void *e) { (void)e; return NULL; }",
    "udev_enumerate_scan_devices": "int udev_enumerate_scan_devices(void *e) { (void)e; return 0; }",
    "udev_enumerate_scan_subsystems": "int udev_enumerate_scan_subsystems(void *e) { (void)e; return 0; }",
    "udev_enumerate_get_list_entry": "void *udev_enumerate_get_list_entry(void *e) { (void)e; return NULL; }",
    "udev_list_entry_get_next": "void *udev_list_entry_get_next(void *l) { (void)l; return NULL; }",
    "udev_list_entry_get_name": "const char *udev_list_entry_get_name(void *l) { (void)l; return NULL; }",
    "udev_list_entry_get_value": "const char *udev_list_entry_get_value(void *l) { (void)l; return NULL; }",
    "udev_device_ref": "void *udev_device_ref(void *d) { return d; }",
    "udev_device_unref": "void *udev_device_unref(void *d) { (void)d; return NULL; }",
    "udev_monitor_ref": "void *udev_monitor_ref(void *m) { return m; }",
    "udev_monitor_unref": "void *udev_monitor_unref(void *m) { (void)m; return NULL; }",
    "udev_monitor_get_fd": "int udev_monitor_get_fd(void *m) { (void)m; return -1; }",
    "udev_monitor_enable_receiving": "int udev_monitor_enable_receiving(void *m) { (void)m; return -1; }",
    "udev_device_set_sysattr_value":
        "int udev_device_set_sysattr_value(void *d, const char *a, const char *v) "
        "{ (void)d; (void)a; (void)v; return -1; }",
}

# The functions Vivado most likely uses, defined even if objdump finds no reference to them.
DEFAULT = sorted(KNOWN) + [
    "udev_enumerate_add_match_subsystem", "udev_enumerate_add_match_sysattr",
    "udev_enumerate_add_match_property", "udev_enumerate_add_match_sysname",
    "udev_enumerate_add_match_parent", "udev_enumerate_add_match_tag",
    "udev_enumerate_add_match_is_initialized", "udev_enumerate_add_nomatch_subsystem",
    "udev_enumerate_add_syspath", "udev_enumerate_get_udev", "udev_list_entry_get_by_name",
    "udev_device_new_from_syspath", "udev_device_new_from_devnum",
    "udev_device_new_from_subsystem_sysname", "udev_device_new_from_device_id",
    "udev_device_new_from_environment", "udev_device_get_udev", "udev_device_get_parent",
    "udev_device_get_parent_with_subsystem_devtype", "udev_device_get_devnode",
    "udev_device_get_syspath", "udev_device_get_sysname", "udev_device_get_sysnum",
    "udev_device_get_subsystem", "udev_device_get_devtype", "udev_device_get_devpath",
    "udev_device_get_driver", "udev_device_get_action", "udev_device_get_devnum",
    "udev_device_get_seqnum", "udev_device_get_sysattr_value", "udev_device_get_property_value",
    "udev_device_get_properties_list_entry", "udev_device_get_devlinks_list_entry",
    "udev_device_get_tags_list_entry", "udev_device_get_sysattr_list_entry",
    "udev_device_get_is_initialized", "udev_device_get_usec_since_initialized",
    "udev_device_has_tag", "udev_monitor_new_from_netlink",
    "udev_monitor_filter_add_match_subsystem_devtype", "udev_monitor_receive_device",
]

BASE_VERSION = "LIBUDEV_183"
UND = re.compile(r"\*UND\*\s+\S+\s+\(?([A-Za-z0-9_.]+)\)?\s+(udev_\w+)\s*$")


def is_elf(path):
    try:
        with open(path, "rb") as f:
            return f.read(4) == b"\x7fELF"
    except OSError:
        return False


def references(root):
    """{function: version} for the libudev functions Vivado's binaries import."""
    found = {}
    dirs = [os.path.join(root, d) for d in ("lib/lnx64.o", "bin/unwrapped/lnx64.o")]
    for d in dirs:
        if not os.path.isdir(d):
            continue
        for name in os.listdir(d):
            path = os.path.join(d, name)
            if not os.path.isfile(path) or not is_elf(path):
                continue
            try:
                out = subprocess.run(["objdump", "-T", path], capture_output=True, text=True).stdout
            except FileNotFoundError:
                print("udev_stub.py: objdump not found; using the default list", file=sys.stderr)
                return {}
            for line in out.splitlines():
                m = UND.search(line)
                if m and m.group(1).startswith("LIBUDEV"):
                    found.setdefault(m.group(2), m.group(1))
    return found


def main(argv):
    if len(argv) != 3:
        sys.exit(__doc__.strip().splitlines()[2].strip())
    root, out = argv[1], argv[2]
    os.makedirs(out, exist_ok=True)

    refs = references(root)
    version = {f: BASE_VERSION for f in DEFAULT}
    version.update(refs)

    src = ["/* udev_stub.c -- written by udev_stub.py: a libudev.so.1 that finds nothing. */",
           "#include <stddef.h>"]
    for f in sorted(version):
        src.append(KNOWN.get(f, f"long {f}(void) {{ return 0; }}"))
    nodes = {}
    for f, v in version.items():
        nodes.setdefault(v, []).append(f)
    # Each version node lists its functions; the base node also hides everything else.
    order = sorted(nodes, key=lambda v: [int(x) if x.isdigit() else x for x in re.split(r"(\d+)", v)])
    mapping = []
    for i, v in enumerate(order):
        body = " ".join(f"{f};" for f in sorted(nodes[v]))
        local = " local: *;" if i == 0 else ""
        mapping.append(f"{v} {{ global: {body}{local} }};")

    c_path, map_path, so_path = (os.path.join(out, n) for n in ("udev_stub.c", "udev_stub.map", "libudev.so.1"))
    with open(c_path, "w") as f:
        f.write("\n".join(src) + "\n")
    with open(map_path, "w") as f:
        f.write("\n".join(mapping) + "\n")
    cmd = ["gcc", "-shared", "-fPIC", "-O2", "-Wl,-soname,libudev.so.1", f"-Wl,--version-script={map_path}",
           "-o", so_path, c_path]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        sys.exit("udev_stub.py: gcc failed:\n" + r.stderr)
    print(f"udev_stub.py: {len(refs)} libudev functions referenced by Vivado "
          f"({', '.join(sorted(set(refs.values()))) or 'none found'}); "
          f"{len(version)} defined in {so_path}")


if __name__ == "__main__":
    main(sys.argv)
