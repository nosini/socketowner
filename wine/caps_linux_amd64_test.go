package wine

import (
	"os"
	"slices"
	"testing"

	"golang.org/x/sys/unix"
)

func TestClearCapBits(t *testing.T) {
	data := [2]unix.CapUserData{
		{Effective: ^uint32(0), Permitted: ^uint32(0), Inheritable: ^uint32(0)},
		{Effective: ^uint32(0), Permitted: ^uint32(0), Inheritable: ^uint32(0)},
	}
	dropped := []uint{unix.CAP_BPF, unix.CAP_PERFMON, unix.CAP_NET_ADMIN, unix.CAP_CHOWN}
	clearCapBits(&data, dropped)

	for _, c := range dropped {
		mask := uint32(1) << (c % 32)
		word := data[c/32]
		if word.Effective&mask != 0 || word.Permitted&mask != 0 || word.Inheritable&mask != 0 {
			t.Fatalf("cap %d still set: %+v", c, word)
		}
	}
	for _, kept := range []uint{unix.CAP_SYS_PTRACE, unix.CAP_DAC_READ_SEARCH} {
		mask := uint32(1) << (kept % 32)
		word := data[kept/32]
		if word.Effective&mask == 0 || word.Permitted&mask == 0 || word.Inheritable&mask == 0 {
			t.Fatalf("cap %d unexpectedly cleared: %+v", kept, word)
		}
	}
}

func TestLoaderCapsToDrop(t *testing.T) {
	egid := os.Getegid()
	if caps := loaderCapsToDrop("", 999999); !slices.Contains(caps, unix.CAP_CHOWN) {
		t.Fatalf("without pin, CAP_CHOWN should be dropped: %v", caps)
	}
	if caps := loaderCapsToDrop("/sys/fs/bpf/mihomo/maps", -1); !slices.Contains(caps, unix.CAP_CHOWN) {
		t.Fatalf("without reader group, CAP_CHOWN should be dropped: %v", caps)
	}
	if caps := loaderCapsToDrop("/sys/fs/bpf/mihomo/maps", egid); !slices.Contains(caps, unix.CAP_CHOWN) {
		t.Fatalf("with effective gid %d, CAP_CHOWN should be dropped: %v", egid, caps)
	}
	// A group ID the test process is not a member of requires CAP_CHOWN to re-pin.
	const foreignGID = 65530
	groups, _ := os.Getgroups()
	if foreignGID != egid && !slices.Contains(groups, foreignGID) {
		caps := loaderCapsToDrop("/sys/fs/bpf/mihomo/maps", foreignGID)
		if slices.Contains(caps, unix.CAP_CHOWN) {
			t.Fatalf("foreign reader gid %d must keep CAP_CHOWN: %v", foreignGID, caps)
		}
		for _, want := range []uint{unix.CAP_BPF, unix.CAP_PERFMON, unix.CAP_NET_ADMIN} {
			if !slices.Contains(caps, want) {
				t.Fatalf("missing cap %d in %v", want, caps)
			}
		}
	}
}

func TestDropLoaderCapsSucceedsUnprivileged(t *testing.T) {
	if err := dropLoaderCaps("", -1); err != nil {
		t.Fatalf("dropLoaderCaps failed: %v", err)
	}
}
