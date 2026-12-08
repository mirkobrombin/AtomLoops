// Command atomd is the Atom Loops OTA daemon: the running-system half of the
// deployment.json WAL protocol. Run as a service under the init.
//
//	atomd boot-success [--wal P] [--health-dir D]   greenboot: confirm/promote a candidate
//	atomd status       [--wal P]                    print the WAL summary
//	atomd stage --manifest URL [--wal P] [--pubkey F] fetch+verify+stage a signed update
//	atomd deploy <ver> [--wal P]                    mark a local candidate pending (WAL only)
//	atomd run [--manifest URL] [--wal P] [--cron C]  daemon: greenboot at start + scheduled update checks
//	atomd rollback     [--wal P]                    return to last_known_good
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/mirkobrombin/atomloops/internal/abl"
	"github.com/mirkobrombin/atomloops/internal/audit"
	"github.com/mirkobrombin/atomloops/internal/defaults"
	"github.com/mirkobrombin/atomloops/internal/otad"
	"github.com/mirkobrombin/atomloops/internal/recovery"
	"github.com/mirkobrombin/atomloops/internal/sealedlog"
	"github.com/mirkobrombin/go-foundation/pkg/scheduler"
)

// runDaemon is atomd as a long-running service under the init: it confirms/promotes
// the current boot (greenboot) at startup, then, if a manifest is configured, checks
// for updates on a schedule (go-foundation's scheduler) and stages any it verifies.
// Blocks until SIGTERM/SIGINT.
// argList is a flag that collects one program argument per occurrence, so a
// command reaches exec as an explicit list and never through a shell.
type argList []string

func (a *argList) String() string { return strings.Join(*a, " ") }

func (a *argList) Set(v string) error {
	*a = append(*a, v)
	return nil
}

func counterFlags(fs *flag.FlagSet) (read, advance *argList) {
	read, advance = &argList{}, &argList{}
	fs.Var(read, "counter-read", "hardware counter read command (TPM2/RPMB), one argument per flag; overrides --counter")
	fs.Var(advance, "counter-advance", "hardware counter advance command, one argument per flag (ATOM_COUNTER=target)")
	return read, advance
}

// pickCounter selects the anti-rollback backend: the command-driven hardware
// counter (TPM2/RPMB) when both commands are given, otherwise the software file
// counter.
func pickCounter(filePath string, read, advance argList) otad.CounterStore {
	if len(read) > 0 && len(advance) > 0 {
		return otad.CommandCounter{ReadArgv: read, AdvanceArgv: advance}
	}
	return otad.FileCounter{Path: filePath}
}

func emitBootRecord(code sealedlog.Code) {
	for i := 0; i < 50; i++ {
		if sealedlog.Emit(sealedlog.DefaultSocket, sealedlog.Record{Component: sealedlog.CompAtomd, Code: code}) == nil {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func runDaemon(wal, healthDir string, store otad.CounterStore, auditPath, manifestURL, revocationURL, pubkeyPath, cron, installedMarker string, dirs otad.StageDirs) int {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	if !isInstalled(installedMarker) {
		fmt.Printf("atomd: live/uninstalled system (no %s), staying inert: no boot-success, no counter, no update checks\n", installedMarker)
		<-ctx.Done()
		return 0
	}

	if msg, err := otad.BootSuccess(wal, healthDir, store, dirs); err != nil {
		fmt.Fprintln(os.Stderr, "atomd: boot-success:", err)
		emitBootRecord(sealedlog.CodeFail)
	} else {
		fmt.Println(msg)
		audit.Append(auditPath, "boot-success", msg, time.Now)
		emitBootRecord(sealedlog.OtaHealthy)
		markBootSlot()
	}

	sched := scheduler.New(scheduler.WithLogger(func(m string) { fmt.Println("atomd:", m) }))
	if manifestURL != "" {
		pubkey, err := os.ReadFile(pubkeyPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "atomd: read pubkey: %v\n", err)
			return 1
		}
		sched.Register(scheduler.Job{
			Name: "update-check",
			Cron: cron,
			Handler: func(ctx context.Context) error {
				msg, err := otad.Stage(ctx, wal, manifestURL, revocationURL, pubkey, dirs)
				if err == nil {
					fmt.Println("atomd:", msg)
					audit.Append(auditPath, "stage", msg, time.Now)
					_ = sealedlog.Emit(sealedlog.DefaultSocket, sealedlog.Record{Component: sealedlog.CompAtomd, Code: sealedlog.OtaStaged})
				}
				return err
			},
		})
	}
	if err := sched.Start(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "atomd:", err)
		return 1
	}
	<-ctx.Done()
	_ = sched.Stop(context.Background())
	return 0
}

const defaultWAL = "/boot/rootfs/deployment.json"
const defaultHealthDir = "/etc/atom/health.d"
const defaultCounter = "/var/lib/atom/anti-rollback"
const defaultAudit = "/var/log/atom/history.jsonl"

// defaultInstalledMarker is written by the initramfs only when it mounts a real,
// same-disk persistent /var (an installed system). A live USB boot gets tmpfs /var
// and no marker. atomd fails safe: without this marker it never confirms a boot,
// advances the anti-rollback counter, or stages -- so a live boot on someone
// else's machine cannot touch that machine's per-machine hardware state (TPM/RPMB).
const defaultInstalledMarker = "/run/atom/installed"

// isInstalled reports whether this is an installed system (marker present).
func isInstalled(marker string) bool {
	_, err := os.Stat(marker)
	return err == nil
}

var version = "dev"

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		usage()
		return 2
	}
	cmd, rest := args[0], args[1:]
	set, err := defaults.For("atomd", cmd, otad.Arch(runtime.GOARCH))
	if err != nil {
		fmt.Fprintf(os.Stderr, "atomd: defaults: %v\n", err)
		return 1
	}
	if set.Skip {
		return 0
	}
	rest = append(set.Arguments, rest...)
	switch cmd {
	case "init":
		fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
		wal := fs.String("wal", defaultWAL, "path to deployment.json")
		dev := fs.String("device-id", "unknown", "device id to record")
		if err := fs.Parse(rest); err != nil {
			return 2
		}
		if fs.NArg() != 1 {
			fmt.Fprintln(os.Stderr, "atomd init: needs exactly one <version> (flags before it)")
			return 2
		}
		return report(otad.Init(*wal, *dev, fs.Arg(0)))
	case "run":
		fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
		wal := fs.String("wal", defaultWAL, "path to deployment.json")
		hd := fs.String("health-dir", defaultHealthDir, "health-check executables dir")
		ht := fs.Duration("health-timeout", 0, "bound for each health check (0 keeps 30s)")
		manifest := fs.String("manifest", "", "manifest URL to poll for updates (empty = greenboot only)")
		pubkeyPath := fs.String("pubkey", "/etc/atom/root.pub", "root public key file")
		cron := fs.String("cron", "0 * * * *", "update-check cron (default hourly)")
		revocation := fs.String("revocation", "", "root-signed revocation list URL (empty to skip)")
		counter := fs.String("counter", defaultCounter, "anti-rollback counter file")
		counterRead, counterAdvance := counterFlags(fs)
		auditPath := fs.String("audit", defaultAudit, "update-history log")
		installed := fs.String("installed-marker", defaultInstalledMarker, "path the initramfs writes on an installed system; absent = live, atomd inert")
		rootfsDir := fs.String("rootfs-dir", "/boot/rootfs", "where rootfs-next lands")
		espDir := fs.String("esp-dir", "/boot/efi/EFI/atom", "where kernelcache-next lands")
		firmwareDir := fs.String("firmware-dir", "/boot/firmware", "where the firmware add-on track lands")
		if err := fs.Parse(rest); err != nil {
			return 2
		}
		otad.SetHealthTimeout(*ht)
		return runDaemon(*wal, *hd, pickCounter(*counter, *counterRead, *counterAdvance), *auditPath, *manifest, *revocation, *pubkeyPath, *cron, *installed,
			otad.StageDirs{Rootfs: *rootfsDir, ESP: *espDir, Firmware: *firmwareDir})
	case "recover":
		fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
		wal := fs.String("wal", defaultWAL, "path to deployment.json")
		addr := fs.String("addr", ":7654", "recovery HTTP listen address")
		auditPath := fs.String("audit", defaultAudit, "update-history log for /history")
		rootfsDir := fs.String("rootfs-dir", "/boot/rootfs", "rootfs slot dir (for rollback boot-state)")
		espDir := fs.String("esp-dir", "/boot/efi/EFI/atom", "ESP slot dir (for rollback boot-state)")
		if err := fs.Parse(rest); err != nil {
			return 2
		}
		fmt.Printf("atomd: recovery API on %s\n", *addr)
		if err := recovery.New(*wal, *auditPath, otad.StageDirs{Rootfs: *rootfsDir, ESP: *espDir}).ListenAndServe(*addr); err != nil {
			fmt.Fprintln(os.Stderr, "atomd:", err)
			return 1
		}
		return 0
	case "stage":
		fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
		wal := fs.String("wal", defaultWAL, "path to deployment.json")
		manifest := fs.String("manifest", "", "signed manifest URL to fetch")
		pubkeyPath := fs.String("pubkey", "/etc/atom/root.pub", "root public key file (32 raw bytes)")
		revocation := fs.String("revocation", "", "root-signed revocation list URL (empty to skip)")
		rootfsDir := fs.String("rootfs-dir", "/boot/rootfs", "where rootfs-next lands")
		espDir := fs.String("esp-dir", "/boot/efi/EFI/atom", "where kernelcache-next lands")
		firmwareDir := fs.String("firmware-dir", "/boot/firmware", "where the firmware add-on track lands")
		if err := fs.Parse(rest); err != nil {
			return 2
		}
		if *manifest == "" {
			fmt.Fprintln(os.Stderr, "atomd stage: --manifest URL required")
			return 2
		}
		pubkey, err := os.ReadFile(*pubkeyPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "atomd stage: read pubkey: %v\n", err)
			return 1
		}
		return report(otad.Stage(context.Background(), *wal, *manifest, *revocation, pubkey,
			otad.StageDirs{Rootfs: *rootfsDir, ESP: *espDir, Firmware: *firmwareDir}))
	case "boot-success":
		fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
		wal := fs.String("wal", defaultWAL, "path to deployment.json")
		hd := fs.String("health-dir", defaultHealthDir, "directory of health-check executables")
		ht := fs.Duration("health-timeout", 0, "bound for each health check (0 keeps 30s)")
		counter := fs.String("counter", defaultCounter, "anti-rollback counter file")
		counterRead, counterAdvance := counterFlags(fs)
		installed := fs.String("installed-marker", defaultInstalledMarker, "path the initramfs writes on an installed system; absent = live, boot-success is a no-op")
		rootfsDir := fs.String("rootfs-dir", "/boot/rootfs", "rootfs slot dir (for promote rename + boot-state)")
		espDir := fs.String("esp-dir", "/boot/efi/EFI/atom", "ESP slot dir (for promote rename + boot-state)")
		rebootCmd := fs.String("reboot-command", "", "command run when the booted candidate fails its health gate and is abandoned (empty: stay up)")
		if err := fs.Parse(rest); err != nil {
			return 2
		}
		otad.SetHealthTimeout(*ht)
		if !isInstalled(*installed) {
			fmt.Printf("atomd: live/uninstalled system (no %s), boot-success is a no-op\n", *installed)
			return 0
		}
		msg, err := otad.BootSuccess(*wal, *hd, pickCounter(*counter, *counterRead, *counterAdvance), otad.StageDirs{Rootfs: *rootfsDir, ESP: *espDir})
		if errors.Is(err, otad.ErrCandidateAbandoned) {
			emitBootRecord(sealedlog.OtaRollback)
			fmt.Fprintf(os.Stderr, "atomd: %v\n", err)
			return rebootAfterAbandon(*rebootCmd)
		}
		code := sealedlog.OtaHealthy
		if err != nil {
			code = sealedlog.CodeFail
		} else {
			markBootSlot()
		}
		emitBootRecord(code)
		return report(msg, err)
	case "recovery":
		return runRecovery(rest)
	case "loader":
		return runLoader(rest)
	case "status":
		fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
		wal := fs.String("wal", defaultWAL, "path to deployment.json")
		if err := fs.Parse(rest); err != nil {
			return 2
		}
		return report(otad.Status(*wal))
	case "deploy":
		fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
		wal := fs.String("wal", defaultWAL, "path to deployment.json")
		if err := fs.Parse(rest); err != nil {
			return 2
		}
		if fs.NArg() != 1 {
			fmt.Fprintln(os.Stderr, "atomd deploy: needs exactly one <version>")
			return 2
		}
		return report(otad.Deploy(*wal, fs.Arg(0)))
	case "rollback":
		fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
		wal := fs.String("wal", defaultWAL, "path to deployment.json")
		rootfsDir := fs.String("rootfs-dir", "/boot/rootfs", "rootfs slot dir (for boot-state)")
		espDir := fs.String("esp-dir", "/boot/efi/EFI/atom", "ESP slot dir (for boot-state)")
		if err := fs.Parse(rest); err != nil {
			return 2
		}
		return report(otad.Rollback(*wal, otad.StageDirs{Rootfs: *rootfsDir, ESP: *espDir}))
	case "firmware-confirm":
		fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
		wal := fs.String("wal", defaultWAL, "path to deployment.json")
		firmwareDir := fs.String("firmware-dir", "/boot/firmware", "firmware slot dir (holds per-bundle subdirs)")
		bundle := fs.String("bundle", "", "firmware bundle name to confirm; empty applies to every pending bundle")
		installed := fs.String("installed-marker", defaultInstalledMarker, "path the initramfs writes on an installed system; absent = live, firmware-confirm is a no-op")
		probeOK := fs.Bool("probe-ok", false, "true if the device-probe bound the candidate firmware clean; false rolls it back")
		probeMounts := fs.Bool("probe-mounts", false, "settle every bundle from whether its verified erofs is mounted this boot")
		mounts := fs.String("mounts", "/proc/mounts", "mount table read by --probe-mounts")
		mountPrefix := fs.String("mount-prefix", otad.DefaultFirmwareMountPrefix, "mount point of a bundle, followed by its name")
		if err := fs.Parse(rest); err != nil {
			return 2
		}
		if !isInstalled(*installed) {
			fmt.Printf("atomd: live/uninstalled system (no %s), firmware-confirm is a no-op\n", *installed)
			return 0
		}
		dirs := otad.StageDirs{Firmware: *firmwareDir}
		if *probeMounts {
			return report(otad.FirmwareProbeConfirm(*wal, dirs, *mounts, *mountPrefix))
		}
		if *bundle == "" {
			return report(otad.FirmwareBootConfirmAll(*wal, dirs, *probeOK))
		}
		return report(otad.FirmwareBootConfirm(*wal, dirs, *bundle, *probeOK))
	case "version", "--version", "-v":
		fmt.Printf("atomd %s\n", version)
		return 0
	default:
		usage()
		return 2
	}
}

func rebootAfterAbandon(command string) int {
	argv := strings.Fields(command)
	if len(argv) == 0 {
		return 1
	}
	emitBootRecord(sealedlog.OtaReboot)
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		fmt.Fprintf(os.Stderr, "atomd: reboot after abandoning the candidate: %v\n", err)
	}
	return 1
}

func report(msg string, err error) int {
	if err != nil {
		fmt.Fprintf(os.Stderr, "atomd: %v\n", err)
		return 1
	}
	fmt.Println(msg)
	return 0
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: atomd <init|run|recover|stage|boot-success|firmware-confirm|status|deploy|rollback|version> [flags]")
}

// markBootSlot tells a bootloader that keeps A/B slot state on the disk that
// the slot it started booted, once the system is confirmed good.
func markBootSlot() {
	msg, err := abl.MarkBootedSlot("/sys/block", "/dev")
	if err != nil {
		fmt.Fprintln(os.Stderr, "atomd: boot slot:", err)
	} else if msg != "" {
		fmt.Println("atomd:", msg)
	}
}
