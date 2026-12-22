package wine

import (
	"fmt"
	"os"
	"runtime"
	"slices"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// loaderCaps lists capabilities needed only while loading and attaching the
// observer's BPF programs. After startup, map lookups/updates and re-pinning
// open map descriptors need none of them.
var loaderCaps = []uint{
	unix.CAP_BPF,
	unix.CAP_PERFMON,
	unix.CAP_NET_ADMIN,
}

// canChgrpWithoutCap reports whether this process can change the group of a
// file it creates to gid without CAP_CHOWN: either no group change is needed,
// or gid is already in the process's effective or supplementary groups.
func canChgrpWithoutCap(pin string, gid int) bool {
	if pin == "" || gid < 0 || gid == os.Getegid() {
		return true
	}
	groups, err := os.Getgroups()
	if err != nil {
		return false
	}
	return slices.Contains(groups, gid)
}

func loaderCapsToDrop(pin string, gid int) []uint {
	caps := append([]uint(nil), loaderCaps...)
	if canChgrpWithoutCap(pin, gid) {
		caps = append(caps, unix.CAP_CHOWN)
	}
	return caps
}

func clearCapBits(data *[2]unix.CapUserData, caps []uint) {
	for _, c := range caps {
		idx := c / 32
		if int(idx) >= len(data) {
			continue
		}
		mask := uint32(1) << (c % 32)
		data[idx].Effective &^= mask
		data[idx].Permitted &^= mask
		data[idx].Inheritable &^= mask
	}
}

// dropLoaderCaps clears startup-only capabilities from every OS thread's
// effective, permitted, and inheritable sets. CAP_CHOWN is dropped too when
// re-pinning does not need it (for example when the reader group is a
// supplementary group of the service).
func dropLoaderCaps(pin string, gid int) error {
	caps := loaderCapsToDrop(pin, gid)
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3, Pid: 0}
	var data [2]unix.CapUserData
	if err := unix.Capget(&hdr, &data[0]); err != nil {
		return fmt.Errorf("read capabilities: %w", err)
	}
	clearCapBits(&data, caps)
	_, _, errno := syscall.AllThreadsSyscall(
		unix.SYS_CAPSET,
		uintptr(unsafe.Pointer(&hdr)),
		uintptr(unsafe.Pointer(&data[0])),
		0,
	)
	runtime.KeepAlive(&hdr)
	runtime.KeepAlive(&data)
	if errno != 0 {
		return fmt.Errorf("drop loader capabilities: %w", errno)
	}
	return nil
}
