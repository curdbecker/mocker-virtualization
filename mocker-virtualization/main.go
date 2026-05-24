// mocker-virtualization - a (shockingly) simple replacement for com.docker.virtualization
//
// Mirrors com.docker.virtualizations's command line arguments (see --help).
// The command lines are roughly translated as follows:
//
//   --kernel + --cmdline + initrd=/dev/null  -> Linux bootloader
//   --disk                                   -> virtio-blk (1st)
//   --boot                                   -> virtio-blk (2nd)
//   --cpus / --memoryMiB                     -> vCPUs / memory
//   --console-log                            -> virtio-serial logFilePath
//   --virtiofs <dir>                         -> virtio-fs mountTag=virtiofsN
//   --rosetta                                -> rosetta mountTag=ROSETTA
//   primary  net: unixSocketPath=...ethernet-vfkit.sock, mac from file 0 in data dir
//   --kernel-for-udp: secondary NAT net,     mac from file 1 in data dir
//   --watchdog: a bit unclear and not worth the trouble -> ignored
//   --networkType:    accepted and ignored (always the vfkit unix socket)
//
// The VPNKit connection is established via UNIX socket exposed as
// virtio-vsock on port 1999. The VPNKit forwarder is also started in this
// binary.
//
// Due to the fact that we don't connect to Docker Desktop's upstream VPNKit
// socket anymore, it won't start the GRPC DNS resolver for the VM anymore.
// Therefore, we also start a small GRPC DNS resolver ourselves that provides
// internal and external name resolution to the VM. Otherwise, the VM won't
// be able to start at all.
//
// macaddr files and the vfkit socket live under the Docker Desktop data
// directory; the path is derived from $HOME and matches what the original
// tool uses.
//
// Our additional and replacement sockets live in the VM's data subdirectory
// to prevent races between us and com.docker.backend. We obtain and modify
// the services that shall be exposed to the VM from com.docker.backend and
// transparently redirect them to our sockets as appropriate.

//go:build darwin

package main

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/Code-Hex/vz/v3"
	"github.com/crc-org/vfkit/pkg/config"
	"github.com/crc-org/vfkit/pkg/vf"
	dnsproxy "github.com/curdbecker/grpc-dnsproxy/pkg"
	"github.com/moby/vpnkit/go/pkg/vpnkit/control"
	log "github.com/sirupsen/logrus"
	"github.com/spf13/cobra"
	"github.com/txn2/txeh"
)

type opts struct {
	kernel       string
	cmdline      string
	boot         string
	disk         string
	cpus         int
	memoryMiB    int
	virtiofs     []string
	rosetta      bool
	consoleLog   string
	networkType  string // accepted, ignored
	kernelForUDP bool
	watchdog     bool
}

func main() {
	o := &opts{}
	root := &cobra.Command{
		Use:           "run",
		Short:         "Run a Linux VM with virtualization.framework. This does maybe look an internal component of some product, but it is certainly not.",
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(_ *cobra.Command, _ []string) error {
			return run(o)
		},
	}
	f := root.Flags()
	f.StringVar(&o.kernel, "kernel", "", "location of kernel")
	f.StringVar(&o.cmdline, "cmdline", "", "kernel commandline")
	f.StringVar(&o.boot, "boot", "", "boot image")
	f.StringVar(&o.disk, "disk", "./build/hypervisor.disk", "backing file for disk")
	f.IntVar(&o.cpus, "cpus", 0, "number of virtual CPUs")
	f.IntVar(&o.memoryMiB, "memoryMiB", 0, "memory size in MiB")
	f.StringArrayVar(&o.virtiofs, "virtiofs", nil, "directory to share on virtiofs")
	f.BoolVar(&o.rosetta, "rosetta", false, "enable Rosetta for Linux")
	f.StringVar(&o.consoleLog, "console-log", "", "log the serial console to this file")
	f.StringVar(&o.networkType, "networkType", "", "use this network implementation (accepted; ignored)")
	f.BoolVar(&o.kernelForUDP, "kernel-for-udp", false, "use kernel networking for UDP")
	f.BoolVar(&o.watchdog, "watchdog", false, "maintain a pipe to the parent via stdin and exit when it closes (accepted; ignored)")

	if err := root.Execute(); err != nil {
		log.Errorf("%v", err)
		os.Exit(1)
	}
}

// dockerDesktopVMDir is the Docker Desktop data directory, used
// to find the vfkit socket and per-NIC macaddr files.
func dockerDesktopVMDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, "Library/Containers/com.docker.docker/Data"), nil
}

func readMac(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("reading mac %s: %w", path, err)
	}
	return strings.TrimSpace(string(b)), nil
}

// // Start helpers as separate processes - useful for debugging single components
// func startHelpers() error {
// 	workingDir, err := os.Getwd()
// 	if err != nil {
// 		return err
// 	}

// 	dataDir, err := dockerDesktopVMDir()
// 	if err != nil {
// 		return err
// 	}

// 	vpnkitDataSocket := filepath.Join(dataDir, "vpnkit-data.sock")
// 	vpnkitHandshakeSocket := filepath.Join(dataDir, "vpnkit-handshake.sock")

// 	vpnkitForwarder := exec.Command(
// 		filepath.Join(workingDir, "vpnkit", "vpnkit-forwarder"),
// 		"--data-listen", vpnkitDataSocket,
// 		"--data-listen-handshake", vpnkitHandshakeSocket,
// 		"--bridge-fd-connect", filepath.Join(dataDir, "vpnkit-bridge-fd.sock"),
// 	)
// 	vpnkitForwarder.Stdout = os.Stdout
// 	vpnkitForwarder.Stderr = os.Stderr

// 	dnsInternalGrpcSocket := filepath.Join(dataDir, "dns.internal.grpc.sock")
// 	dnsSystemGrpcSocket := filepath.Join(dataDir, "dns.system.grpc.sock")

// 	dnsproxy := exec.Command(filepath.Join(workingDir, "grpc-dnsproxy", "grpc-dnsproxy"),
// 		"-hosts", filepath.Join(workingDir, "grpc-dnsproxy", "hosts"),
// 		"-listen-internal", dnsInternalGrpcSocket,
// 		"-listen-external", dnsSystemGrpcSocket,
// 		"-log",
// 	)
// 	dnsproxy.Stdout = os.Stdout
// 	dnsproxy.Stderr = os.Stderr

// 	for _, cmd := range []*exec.Cmd{vpnkitForwarder, dnsproxy} {
// 		err := cmd.Start()
// 		if err != nil {
// 			return fmt.Errorf("failed to run %s: %s", cmd.Path, err)
// 		}
// 	}

// 	return nil
// }

// lastUsableIP returns the last host-addressable address in the prefix.
//
// IPv4:
//   - /32              : the address itself (host route)
//   - /31              : the higher of the two addresses (RFC 3021)
//   - /30 and shorter  : broadcast - 1
//
// IPv6: the last address in the prefix (no broadcast concept).
func lastUsableIP(cidr string) string {
	p, err := netip.ParsePrefix(cidr)
	if err != nil {
		return ""
	}
	addr := p.Addr()
	bits := addr.As16()
	hostBits := addr.BitLen() - p.Bits()

	// Set the trailing hostBits to 1 from the low end.
	for i := 15; i >= 0 && hostBits > 0; i-- {
		take := hostBits
		if take > 8 {
			take = 8
		}
		bits[i] |= byte(1<<take - 1)
		hostBits -= take
	}

	var last netip.Addr
	if addr.Is4() {
		last = netip.AddrFrom4([4]byte(bits[12:16]))
	} else {
		last = netip.AddrFrom16(bits)
	}

	// IPv4 /30 and shorter: drop the broadcast.
	if addr.Is4() && p.Bits() < 31 {
		last = last.Prev()
	}
	return last.String()
}

func run(o *opts) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if o.kernel == "" {
		return errors.New("--kernel is required")
	}
	if o.cpus <= 0 {
		return errors.New("--cpus must be > 0")
	}
	if o.memoryMiB <= 0 {
		return errors.New("--memoryMiB must be > 0")
	}

	dataDir, err := dockerDesktopVMDir()
	if err != nil {
		return err
	}
	vmDir := filepath.Join(dataDir, "vms/0")
	vfkitSocket := filepath.Join(dataDir, "ethernet-vfkit.sock")
	bridgeFdSocket := filepath.Join(dataDir, "vpnkit-bridge-fd.sock")
	backendSocket := filepath.Join(dataDir, "backend.sock")

	// retrieve application settings from backend socket
	settings, err := GetSettingsFromBackend(backendSocket)
	if err != nil {
		return fmt.Errorf("failed to retrieve application settings from backend socket: %s", err)
	}
	log.Printf("retrieved following settings via backend socket:\n%s", settings.String())

	// put our sockets into the vm directory, so that we don't race against
	// docker when replacing sockets - that's pretty annoying
	vpnkitDataSocket := filepath.Join(vmDir, "vpnkit-data.sock")
	vpnkitHandshakeSocket := filepath.Join(vmDir, "vpnkit-handshake.sock")

	// these could go into the data dir, since docker will only create them
	// after the VM has been connected to its VPNKit, but that won't happen,
	// since we have our own VPNKit :)
	dnsInternalGrpcSocket := filepath.Join(vmDir, "dns.internal.grpc.sock")
	dnsSystemGrpcSocket := filepath.Join(vmDir, "dns.system.grpc.sock")

	services, err := control.ConnectForServices(bridgeFdSocket)
	if err != nil {
		return fmt.Errorf("failed to retrieve services from bridge-fd socket: %s", err)
	}

	// replace overridden sockets in services
	for _, socketPath := range []string{vpnkitDataSocket, dnsInternalGrpcSocket,
		dnsSystemGrpcSocket} {
		socket := strings.TrimSuffix(filepath.Base(socketPath), filepath.Ext(socketPath))

		if entry, ok := services[socket]; ok {
			entry.Host = socketPath
			services[socket] = entry
		} else {
			return fmt.Errorf("required key %s not found in services", socket)
		}
	}

	log.Printf("using modified services:\n%s", services.String())

	// start VPNKit sockets
	ctrl := control.MakeWithOptions(nil, services, &dataDir)
	go ctrl.Listen(vpnkitDataSocket, false, false, ctx.Done())
	go ctrl.Listen(vpnkitHandshakeSocket, false, true, ctx.Done())

	// create grpc dnsproxy to enable internal and external name resolution for docker
	hosts, _ := txeh.NewHosts(&txeh.HostsConfig{
		ReadFilePath:  "/dev/null",
		WriteFilePath: "/dev/null",
	})

	// the docker internal host is (at least right now) the last addressable
	// IP address in the internal VPNKit subnet
	hostInternalIp := lastUsableIP(settings.VpnkitCIDR)
	if hostInternalIp == "" {
		return fmt.Errorf("failed to parse vpnkitCIDR %s", settings.VpnkitCIDR)
	}
	hosts.AddHost(hostInternalIp, "host.docker.internal.")

	log.Printf("using host file for internal resolver:\n%s", hosts.RenderHostsFile())

	// start dnsproxy
	go dnsproxy.Run(ctx, dnsproxy.Config{
		ListenInternal: dnsInternalGrpcSocket,
		ListenExternal: dnsSystemGrpcSocket,
		Hosts:          hosts,
		LogQueries:     true,
	})

	// --- Bootloader ---
	// initrd=/dev/null mirrors the documented translation; the vfkit
	// linux bootloader requires an initrd path, and /dev/null is the
	// supported way to skip it.
	bl := config.NewLinuxBootloader(o.kernel, o.cmdline, "/dev/null")
	vm := config.NewVirtualMachine(uint(o.cpus), uint64(o.memoryMiB), bl)

	// --- Devices, in the order the original tool emits them ---

	// virtio-blk #1: the root disk (--disk)
	disk, err := config.VirtioBlkNew(o.disk)
	if err != nil {
		return fmt.Errorf("virtio-blk(--disk): %w", err)
	}
	if err := vm.AddDevice(disk); err != nil {
		return err
	}

	// virtio-blk #2: the boot image (--boot)
	if o.boot != "" {
		boot, err := config.VirtioBlkNew(o.boot)
		if err != nil {
			return fmt.Errorf("virtio-blk(--boot): %w", err)
		}
		if err := vm.AddDevice(boot); err != nil {
			return err
		}
	}

	// virtio-serial: console. If --console-log is set, route the
	// guest console to that file (vfkit opens it). Otherwise wire it
	// to our stdio so it surfaces in the parent's logs.
	var serial config.VirtioDevice
	if o.consoleLog != "" {
		serial, err = config.VirtioSerialNew(o.consoleLog)
	} else {
		serial, err = config.VirtioSerialNewStdio()
	}
	if err != nil {
		return fmt.Errorf("virtio-serial: %w", err)
	}
	if err := vm.AddDevice(serial); err != nil {
		return err
	}

	// virtio-net #1: gvisor-vfkit socket, mac from macaddr-0
	mac0, err := readMac(filepath.Join(vmDir, "macaddr-0"))
	if err != nil {
		return err
	}
	net0, err := config.VirtioNetNew(mac0)
	if err != nil {
		return fmt.Errorf("virtio-net(unix): %w", err)
	}
	net0.SetUnixSocketPath(vfkitSocket)
	if err := vm.AddDevice(net0); err != nil {
		return err
	}
	// --networkType is accepted and ignored: the unix socket above
	// is always the primary network device regardless of value.
	if o.networkType != "" {
		log.Debugf("--networkType=%q ignored; using vfkit unix socket %s",
			o.networkType, vfkitSocket)
	}

	// virtio-net #2: NAT, mac from macaddr-1. Only when --kernel-for-udp.
	if o.kernelForUDP {
		mac1, err := readMac(filepath.Join(vmDir, "macaddr-1"))
		if err != nil {
			return err
		}
		net1, err := config.VirtioNetNew(mac1)
		if err != nil {
			return fmt.Errorf("virtio-net(nat): %w", err)
		}
		net1.Nat = true
		if err := vm.AddDevice(net1); err != nil {
			return err
		}
	}

	// virtio-fs: one per --virtiofs, mount tags virtiofs0..N in order.
	for i, dir := range o.virtiofs {
		fs, err := config.VirtioFsNew(dir, fmt.Sprintf("virtiofs%d", i))
		if err != nil {
			return fmt.Errorf("virtio-fs(%s): %w", dir, err)
		}
		if err := vm.AddDevice(fs); err != nil {
			return err
		}
	}

	// rosetta: mount tag ROSETTA
	if o.rosetta {
		ros, err := config.RosettaShareNew("ROSETTA")
		if err != nil {
			return fmt.Errorf("rosetta: %w", err)
		}
		if err := vm.AddDevice(ros); err != nil {
			return err
		}
	}

	// Virtio vSock
	vsock, err := config.VirtioVsockNew(1999, vpnkitHandshakeSocket, true)
	if err != nil {
		return fmt.Errorf("virtio-vsock: %w", err)
	}
	if err := vm.AddDevice(vsock); err != nil {
		return err
	}

	// --- Run the VM ---
	return runVM(vm, o.watchdog)
}

// runVM mirrors vfkit's own runVirtualMachine without the optional
// extras we don't need (REST API, ignition, vsock-on-cmdline,
// timesync, GUI, network block devices).
func runVM(vmConfig *config.VirtualMachine, watchdog bool) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	vfVM, err := vf.NewVirtualMachine(*vmConfig)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Signal handling: SIGINT/SIGTERM -> graceful stop.
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, os.Interrupt, syscall.SIGTERM)
	go func() {
		select {
		case s := <-sigs:
			log.Infof("received %s, requesting VM shutdown", s)
			cancel()
		case <-ctx.Done():
		}
	}()

	if err := vfVM.Start(); err != nil {
		return fmt.Errorf("VM start: %w", err)
	}
	if err := waitForVMState(vfVM, vz.VirtualMachineStateRunning, time.After(5*time.Second)); err != nil {
		return fmt.Errorf("VM did not reach Running: %w", err)
	}
	log.Infof("virtual machine is running")

	// straight copy from https://github.com/crc-org/vfkit/blob/d289cec5e38b4c412079eaa722eeb134e7ac15de/cmd/vfkit/main.go#L241
	// curios that this additional step is also required and not done automatically for a configured VM
	vsockDevs := vmConfig.VirtioVsockDevices()
	for _, vsock := range vsockDevs {
		port := vsock.Port
		socketURL := vsock.SocketURL
		if socketURL == "" {
			// timesync and ignition add a vsock device without an associated URL.
			continue
		}
		var listenStr string
		if vsock.Listen {
			listenStr = " (listening)"
		}
		log.Infof("Exposing vsock port %d on %s%s", port, socketURL, listenStr)
		closer, err := vf.ExposeVsock(vfVM, port, socketURL, vsock.Listen)
		if err != nil {
			log.Warnf("error exposing vsock port %d: %v", port, err)
			continue
		}
		defer closer.Close()
	}

	// Goroutine: wait for VM to stop on its own (e.g. guest poweroff).
	stopped := make(chan error, 1)
	go func() {
		stopped <- waitForVMState(vfVM, vz.VirtualMachineStateStopped, nil)
	}()

	select {
	case err := <-stopped:
		if err != nil {
			return fmt.Errorf("VM stopped with error: %w", err)
		}
		log.Infof("VM stopped")
		return nil
	case <-ctx.Done():
		// Shutdown requested (signal or watchdog).
		return shutdown(vfVM, stopped)
	}
}

func shutdown(vfVM *vf.VirtualMachine, stopped <-chan error) error {
	log.Debugf("shutting down...")
	ok, err := vfVM.RequestStop()
	if err != nil {
		log.Errorf("RequestStop failed: %v", err)
	} else if !ok {
		log.Warnf("VM did not acknowledge stop request")
	}
	select {
	case err := <-stopped:
		if err != nil {
			log.Warnf("shutdown wait error: %v", err)
		}
		return nil
	case <-time.After(5 * time.Second):
		log.Warnf("VM did not stop within 5s, forcing")
		if err := vfVM.Stop(); err != nil {
			return fmt.Errorf("force stop: %w", err)
		}
		return nil
	}
}

func waitForVMState(vm *vf.VirtualMachine, target vz.VirtualMachineState, timeout <-chan time.Time) error {
	// SIGPIPE handling mirrors vfkit: ignore while waiting.
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGPIPE)
	defer signal.Stop(sigCh)

	for {
		select {
		case <-sigCh:
		case s := <-vm.StateChangedNotify():
			if s == target {
				return nil
			}
			if s == vz.VirtualMachineStateError {
				return fmt.Errorf("hypervisor reported error")
			}
		case <-timeout:
			return fmt.Errorf("timeout waiting for VM state %v", target)
		}
	}
}
