//go:build linux

package netem

import (
	"fmt"
	"os"
	"runtime"

	"golang.org/x/sys/unix"
)

// Tun is a TUN device opened inside a named network namespace
// (/var/run/netns/NAME, as created by `ip netns add`).
type Tun struct{ fd int }

// OpenTun attaches to the TUN device dev inside namespace ns. The device must
// exist (`ip -n NS tuntap add dev DEV mode tun`).
func OpenTun(ns, dev string) (*Tun, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	self, err := os.Open(fmt.Sprintf("/proc/self/task/%d/ns/net", unix.Gettid()))
	if err != nil {
		return nil, err
	}
	defer self.Close()
	target, err := os.Open("/var/run/netns/" + ns)
	if err != nil {
		return nil, err
	}
	defer target.Close()
	if err := unix.Setns(int(target.Fd()), unix.CLONE_NEWNET); err != nil {
		return nil, fmt.Errorf("setns %s: %w", ns, err)
	}
	defer unix.Setns(int(self.Fd()), unix.CLONE_NEWNET)
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	ifr, err := unix.NewIfreq(dev)
	if err != nil {
		return nil, err
	}
	ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("TUNSETIFF %s/%s: %w", ns, dev, err)
	}
	return &Tun{fd: fd}, nil
}

// ReadPacket reads one packet.
func (t *Tun) ReadPacket(buf []byte) (int, error) {
	for {
		n, err := unix.Read(t.fd, buf)
		if err == unix.EINTR {
			continue
		}
		return n, err
	}
}

// WritePacket writes one packet.
func (t *Tun) WritePacket(p []byte) error {
	_, err := unix.Write(t.fd, p)
	return err
}
