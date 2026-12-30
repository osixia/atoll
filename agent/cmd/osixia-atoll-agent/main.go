// Command osixia-atoll-agent is Osixia Atoll's privileged system service. Wails stays unprivileged.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"github.com/osixia/atoll/agent/internal/envlist"
	"github.com/osixia/atoll/agent/internal/fido2"
	"github.com/osixia/atoll/agent/internal/isletimages"
	"github.com/osixia/atoll/agent/internal/isletupdate"
	"github.com/osixia/atoll/agent/internal/personaldir"
	"github.com/osixia/atoll/agent/internal/policystore"
	"github.com/osixia/atoll/agent/internal/publicname"
	"github.com/osixia/atoll/agent/internal/retained"
	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
	"github.com/osixia/atoll/contracts/isletfile"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/osixia/atoll/agent/internal/btvm"
	"github.com/osixia/atoll/agent/internal/builtin"
	"github.com/osixia/atoll/agent/internal/catalogtrust"
	"github.com/osixia/atoll/agent/internal/enrollment"
	"github.com/osixia/atoll/agent/internal/firmware"
	"github.com/osixia/atoll/agent/internal/fwvm"
	"github.com/osixia/atoll/agent/internal/holders"
	"github.com/osixia/atoll/agent/internal/hostbt"
	"github.com/osixia/atoll/agent/internal/hostnm"
	"github.com/osixia/atoll/agent/internal/input"
	"github.com/osixia/atoll/agent/internal/journalout"
	"github.com/osixia/atoll/agent/internal/logind"
	"github.com/osixia/atoll/agent/internal/mdmjournal"
	"github.com/osixia/atoll/agent/internal/netvm"
	"github.com/osixia/atoll/agent/internal/sysvm"
	"github.com/osixia/atoll/agent/internal/tpmcounter"
	"github.com/osixia/atoll/agent/internal/usbvm"
	"github.com/osixia/atoll/agent/internal/vault"
	"github.com/osixia/atoll/agent/internal/vaultwork"
	"github.com/osixia/atoll/agent/internal/vminput"
	"github.com/osixia/atoll/agent/internal/vpn"
	"github.com/osixia/atoll/agent/internal/vpnvm"
	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/contracts/clipboard"
	"github.com/osixia/atoll/contracts/devices"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	mdmreportv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/mdmreport/v1"
	"github.com/osixia/atoll/contracts/installmedia"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/contracts/systemaudit"
)

func main() {
	if len(os.Args) == 2 && (os.Args[1] == "--stage-system-boot" || os.Args[1] == "--select-system-boot") {
		if err := systemBootEntry(context.Background(), os.Args[1] == "--select-system-boot"); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "--bind-root-to-prepared-uki" {
		if err := bindRootToPreparedSystem(context.Background()); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "--update-dbx" {
		// Run by osixia-atoll-dbx.service (dbx_update.go, db_update.go): a refusal is
		// said, and tried again at a next start, never sooner.
		if err := applyShippedStart(context.Background(), newDBXUpdate()); err != nil {
			log.Print(err)
		}
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "--release-system-slot" {
		if err := releaseSystemSlot(context.Background()); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) == 2 && (os.Args[1] == "--prepare-mounts" || os.Args[1] == "--prepare-system-update") {
		if err := runSystemPreparation(os.Args[1]); err != nil {
			log.Fatal(err)
		}
		return
	}
	socket := flag.String("socket", agentipc.DefaultSocket, "local API socket")
	state := flag.String("state", "/var/lib/osixia-atoll/agent/vpns.pb", "private persistent state")
	defaults := []string{"windows", agentipc.BuilderEnvironment}
	environments := flag.String("environments", strings.Join(defaults, ","), "trusted environment identifiers, in stable order: an environment added goes last, its network link numbered after the others")
	usbImage := flag.String("usbvm-image", "", "directory of the USB system VM image (scripts/build-usbvm.sh, run by make dev); empty: no USB VM")
	usbDevices := flag.String("usbvm-devices", "", "development only: host USB devices given to the USB VM, as vendor:product in hexadecimal, separated by commas")
	usbControllers := flag.String("usbvm-controllers", "", "USB controllers of the host given whole to the USB VM, as PCI addresses such as 0000:00:14.0, separated by commas")
	btImage := flag.String("btvm-image", "", "directory of the Bluetooth system VM image (scripts/build-btvm.sh, run by make dev), used with the USB VM; empty: the host keeps BlueZ (ARCHITECTURE.md 11.6.4)")
	vpnImage := flag.String("vpnvm-image", "", "directory of the VPN system VM image (scripts/build-vpnvm.sh, run by make dev); without it, the islets run without network")
	fwImage := flag.String("fwvm-image", "", "directory of the firewall system VM image (scripts/build-fwvm.sh, run by make dev); without it, the islets run without network")
	netImage := flag.String("netvm-image", "", "directory of the network system VM image (scripts/build-netvm.sh, run by make dev), used with the firewall VM and --netvm-cards; empty: the host keeps its cards")
	netCards := flag.String("netvm-cards", "", "network cards of the host given whole to the network VM, as PCI addresses such as 0000:00:14.3, separated by commas; empty: the host keeps its cards")
	netStore := flag.String("netvm-store", "/var/lib/osixia-atoll/agent/network.pb", "private persistent Wi-Fi connections of the network VM")
	btStore := flag.String("btvm-store", "/var/lib/osixia-atoll/agent/bluetooth.pb", "private persistent keys of the paired Bluetooth devices of the Bluetooth VM, and whether the Bluetooth is on")
	retainedStore := flag.String("retained-store", "/var/lib/osixia-atoll/agent/retained.json", "keyboards and mice retained, with the identifiers of the persons who retained them (ARCHITECTURE.md 2.1)")
	inputStore := flag.String("input-store", "/var/lib/osixia-atoll/agent/input.json", "private persistent keyboard and mouse settings of the computer, on our ISO only")
	netRelay := flag.String("netvm-relay", "", "network cards of the host relayed to the network VM, as PCI addresses such as 0000:00:1f.6, separated by commas, when their IOMMU group cannot be given whole: less protected")
	hostExtraLinks := flag.String("host-extra-links", "", "for development only, links the computer may use besides the firewall VM, separated by commas, such as docker0,br-*,veth*")
	installation := flag.String("installation", "session", "how Osixia Atoll is installed (ARCHITECTURE.md 11.6.5): session, added to an existing Linux, whose computer holds every function at first; or iso, our ISO, whose system VMs hold them")
	resolve := flag.Bool("resolve-servers", false, "resolve server names on the private DNS socket and exit")
	checkOffice := flag.Bool("check-office", false, "make one exchange of the proof of presence at the office on the private socket and exit")
	holdUSB := flag.Bool("hold-usb", false, "on our ISO, keep the USB controllers of the USB VM from the computer, then load its USB drivers for the others (ARCHITECTURE.md 11.6.2), then exit: run before the agent with full privileges")
	waitSoundOnly := flag.Bool("wait-sound", false, "on our ISO, wait at most 30 seconds for each sound controller to have its card, then exit: run before the lock of the modules (ARCHITECTURE.md 6.0.1)")
	sealOnly := flag.Bool("seal-disks", false, "on our ISO, at the first start clear the TPM and seal root again, then bind root to Secure Boot once it is active under the product's keys (diskseal.go), then exit: run before the agent by its own unit, osixia-atoll-seal-disks.service")
	checkDisksFlag := flag.Bool("check-disks", false, "on our ISO, on a computer installed with an authenticated disk, refuse root or data open without their integrity or its journal (authenticated_disk.go), then exit: run before data is mounted by its own unit, osixia-atoll-check-disks.service")
	vaultSuspend := flag.Bool("vault-suspend", false, "development only, until tried on the computer: wipe the key of the vault from the memory while the computer is locked (luksSuspend), given back by the code of unlocking (ARCHITECTURE.md 11.1.3)")
	managed := &managedIslets{}
	// The memory budget of the islets and the portal (ARCHITECTURE.md
	// 11.1.1).
	managed.budget = &memoryBudget{standby: managed.standbyDomains}
	flag.Parse()
	if *resolve || *checkOffice {
		if os.Geteuid() == 0 || flag.NArg() != 0 || *resolve && *checkOffice || *holdUSB || *sealOnly || *waitSoundOnly || *checkDisksFlag {
			log.Fatal("invalid network task invocation")
		}
		serve := vpn.ServeServerDNS
		if *checkOffice {
			serve = vpn.ServeOfficeCheck
		}
		if err := serve(); err != nil {
			log.Fatal(err)
		}
		return
	}
	if os.Geteuid() != 0 || flag.NArg() != 0 {
		log.Fatal("osixia-atoll-agent must run as root")
	}
	if *holdUSB {
		if *installation == "iso" {
			holdUSBControllers(context.Background())
		}
		return
	}
	if *waitSoundOnly {
		if *installation == "iso" {
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			waitForSound(ctx)
			stop()
		}
		return
	}
	if *checkDisksFlag {
		if *installation == "iso" {
			checkDisksOnly(context.Background())
		}
		return
	}
	if *sealOnly {
		if *installation == "iso" {
			sealDisks(context.Background(), newDiskSeal())
		}
		return
	}
	// The account served (served_account.go): in an added session, the one
	// on the screen, followed by seat; on our ISO, that of the person, bound
	// once she is known (account_binding.go), none before: served stays
	// empty until then, the sockets and folders of the account root's alone.
	iso := *installation == "iso"
	// The journal, which never holds the agent, and says when it no longer
	// keeps anything (journal_failure.go).
	output := journalout.Open(iso, stateChanges.bump)
	if output != nil {
		log.SetOutput(output)
	}
	// The TPM held while the first start is not over (tpm_held.go).
	tpmHeld = heldAtStart(iso, tpmReadyMark)
	binding := &accountBinding{}
	var served servedAccount
	seat, err := logind.FollowSeat(context.Background())
	if err != nil {
		log.Fatal("logind: ", err)
	}
	if !iso {
		waitCtx, stopWait := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		served, err = waitServedAccount(waitCtx, seat)
		stopWait()
		if errors.Is(err, errNoAccount) {
			return
		}
		if err != nil {
			log.Fatal(err)
		}
		binding.account.set(served)
	}
	// Another account on the screen (otherOnScreen below): the agent ends,
	// after everything below has stopped, for systemd to start it again.
	var otherAccount atomic.Bool
	defer func() {
		if otherAccount.Load() {
			log.Print("osixia-atoll-agent starts again for the account on the screen")
			os.Exit(exitOtherAccount)
		}
	}()
	defer mdmjournal.FlushRepeated()
	// The docks lent without question are the person's, sealed in their
	// space (ARCHITECTURE.md 2.1): none before it opens.
	lendMemory.Store(usbvm.NewLendMemory(personaldir.Closed{}))
	base := strings.Split(*environments, ",")
	if len(base) > envlist.HostIndex {
		log.Fatal("too many environments")
	}
	seen := map[string]bool{}
	for _, e := range base {
		if e == "" || len(e) > 32 || seen[e] || strings.IndexFunc(e, func(r rune) bool { return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') }) >= 0 {
			log.Fatal("invalid environment identifiers")
		}
		seen[e] = true
	}
	// On our ISO, before anything else of the state, what a version of the
	// system leaves to another (state_return.go).
	if iso {
		if back, err := newStateReturn(filepath.Dir(*state), base); err != nil && startCounted() {
			log.Fatal("version of the system not known, its state not copied: ", err)
		} else if err != nil {
			log.Printf("state: version of the system not known, no copy of it: %v", err)
		} else if err := back.prepare(); err != nil {
			log.Fatal("this version refuses to start, the other one starts again: ", err)
		}
	}
	returned := readStateReturned(filepath.Dir(*state))
	// The trusted environments and the stable index of each, which numbers
	// its link (ARCHITECTURE.md 12.10): those of base, then the islets
	// added, kept by the agent alone.
	trusted, err := envlist.Open(filepath.Join(filepath.Dir(*state), "environments.json"), base)
	if err != nil {
		log.Fatal(err)
	}
	if !iso {
		managed.validate(context.Background(), served.uid, trusted)
	}
	// The administrator mode of a standalone computer (ARCHITECTURE.md 12.10).
	counter := securityCounter
	if tpmHeld {
		counter = heldCounter
	}
	administrator, err := openAdministrator(filepath.Join(filepath.Dir(*state), "admin.json"), iso, theTPM(), counter)
	if err != nil {
		log.Printf("administrator protection closed: %v", err)
	}
	// The policies and of the people (ARCHITECTURE.md 8); one
	// that does not read refuses the start rather than loosen what it imposes.
	policies, err := policystore.Open(filepath.Join(filepath.Dir(*state), "policy"))
	if err != nil {
		log.Fatal(err)
	}
	// Older than the counter of the TPM allows, they close the
	// administration and the vaults (security_counter.go).
	if iso {
		holdFloors(administrator, filepath.Dir(*state))
	}
	if err := policies.Protect(administrator); err != nil {
		log.Printf("policies not protected against an older state: %v", err)
	}
	policies.OnAdminMinutesChanged(administrator.SetDurationMinutes)
	// The configuration of the computer may require an administrator code
	// (adminCodeRequired, ARCHITECTURE.md 12.10).
	administrator.RequireCode(codeRequiredBy(policies))
	// And its MDM, no administration on it at all (localAdministration).
	administrator.CloseWhen(policies.AdministrationClosed)
	// Managed, none before it confirms the first administrator code.
	administrator.ManagedWhen(policies.Managed)
	reserveMiB = func() int { return policies.Computer().MemoryReserveGiB() * 1024 }
	// The people of the computer (persons.go): the one open names their
	// policy, their vault, their space and their admission.
	people, err := openPersons(filepath.Join(filepath.Dir(*state), "persons.json"))
	if err != nil {
		log.Fatal(err)
	}
	policies.OnEveryone(people.everyone)
	if err := people.Protect(administrator); err != nil {
		log.Printf("people not protected against an older state: %v", err)
	}
	// In an added session, the person of the account served, found again
	// (ARCHITECTURE.md 2.1); one not made yet is made when its Osixia Atoll
	// session first asks something (withAccountPerson below), none before:
	// nothing served.
	if !iso {
		if err := people.ServeAccount(served.uid); err != nil {
			log.Printf("person of the account %d: %v", served.uid, err)
		}
	}
	// On our ISO, each person has their own Linux account (person_account.go),
	// published again at each start, their home emptied before any session.
	var accounts personAccounts
	if iso {
		if err := people.GiveAccounts(func(id string, uid int) {
			if err := preparePersonAccount(context.Background(), id, uid); err != nil {
				log.Printf("account %d of a person: %v", uid, err)
				return
			}
			accounts.published(uid)
		}); err != nil {
			log.Fatal("accounts of the people: ", err)
		}
		freshPersonHomes(context.Background(), callVault, people)
	}
	// The organization file the installation kept, without an MDM: the
	// export it designates applied on a new computer, as an import by the
	// administrator (organization_file.go). One that does not apply is
	// said, and the computer starts with what it had.
	keptOrganization := &policyTransfer{store: policies, people: people, iso: iso, admin: administrator, now: time.Now}
	if applied, err := applyKeptOrganization(context.Background(), keptOrganizationDir(filepath.Dir(*state)), keptOrganization, people.New(), time.Now()); err != nil {
		log.Printf("organization file kept by the installation: %v", err)
	} else if applied {
		log.Print("organization file kept by the installation: its export applied")
	}
	transferJournal := filepath.Join(filepath.Dir(*state), "import-commit.json")
	if err := recoverTransferCommit(transferJournal, policies, people.Known); err != nil {
		log.Fatal("imports: ", err)
	}
	// The person of this start (persons.go): in an added session, that of
	// the account served; on our ISO, the only one, that of a ticket, or the
	// one chosen on « Qui êtes-vous ? »; empty until then, when nothing of
	// anyone is served.
	person := people.Current
	// Whether a space of the person is open, set below before any VM runs:
	// before, nothing passes but what serves to type the secret
	// (ARCHITECTURE.md 2.1): no network, of the USB VM the input and the
	// security keys, the Bluetooth VM with the keyboards and mice alone.
	var space *personalSpace
	spaceOpen := func() bool { return space != nil && space.Open() }
	// The space of the person open, for what is kept without a system VM;
	// nil before.
	personalFiles := func() personaldir.Files {
		if space == nil || !space.Open() {
			return nil
		}
		return space.Files()
	}
	// The keyboards and mice retained, told by the VMs before they run.
	retainedInputs := retained.Open(*retainedStore)
	retainedInputs.OnChange(stateChanges.bump)
	// The lid: closed, the keyboard of the computer does not count, and the
	// first USB keyboard may pass (vms is set below, before any change can
	// come but that of the lid).
	var lidChanged atomic.Pointer[func()]
	// The download of the system that waits for the lid, set below.
	var downloadLater atomic.Pointer[func()]
	// The lock of the computer (station_lock.go): what follows it is set
	// below, with the network of the islets.
	var lockChanged atomic.Pointer[func()]
	station := newStationLock(func() {
		if f := lockChanged.Load(); f != nil {
			(*f)()
		}
	}, administrator.Lock, logind.InhibitLid)
	station.interfaceWait = interfaceRelease
	applied := func() policy.Policy { return policies.Effective(person()) }
	station.delays.given = applied
	// One lock per account in an added session. On our ISO a single
	// person can be active until reboot, even before binding the account.
	station.restoreLock(filepath.Join(filepath.Dir(*socket), "station-lock-"+strconv.Itoa(served.uid)))
	if station.Locked() {
		station.placeChanged()
	}
	lid := builtin.FollowLid(context.Background(), func(closed bool) {
		station.Lid(closed)
		// Told even when the lock stays as it was, locked already.
		stateChanges.bump()
		if f := lidChanged.Load(); f != nil {
			(*f)()
		}
	})
	station.knowLid(lid.Found(), lid.Closed)
	// What the computer lets in before the opening (ARCHITECTURE.md 2.1),
	// whoever the person chosen.
	bluetoothBeforeOpening := func() bool { return policies.Computer().BluetoothBeforeOpeningOn() }
	retaining(retainedInputs, person, spaceOpen, bluetoothBeforeOpening)
	lockAdmitting(retainedInputs, person, station.Locked)
	// The Bluetooth as the computer and the opening allow it, then as the
	// policy of the person open.
	bluetoothAllowed := func() bool {
		if !spaceOpen() {
			return bluetoothBeforeOpening() && bluetoothBefore(retainedInputs, spaceOpen)
		}
		return policies.Effective(person()).RadiosNow().Bluetooth
	}
	// The rules of the network VM: those of the policy once a space is
	// open, every card and the Wi-Fi off before.
	netRules := func() netvm.Rules {
		r := addressRules(networkRules(policies.Effective(person())), policies.ShownComputer())
		if !spaceOpen() {
			r.ForbidWiFi, r.ForbidCable, r.ForbidRelayed = true, true, true
		}
		return r
	}
	// The vault of the person (ARCHITECTURE.md 6.0.1): while the policy
	// requires it and it is not open, osixia-atoll-agent serves no islet.
	personVault := newVaults(served.uid, person, func() policy.Policy { return policies.Effective(person()) })
	personVault.bound = &binding.account
	// Its key out of the memory while the computer is locked, with the
	// development option (vault_suspend.go); found so, the lock lost by a
	// start of osixia-atoll-agent, the computer locks again: only the code of
	// unlocking gives the key back.
	personVault.suspendOn = *vaultSuspend
	if *vaultSuspend {
		log.Printf("vault: suspended while the computer is locked (--vault-suspend)")
	}
	personVault.foundSuspended = func() { station.Lock() }
	managed.suspended = personVault.suspendedNow
	// The room of data and of the open space (storage_room.go).
	openSpace := func() string {
		if person() == "" || personVault.Locked() {
			return ""
		}
		return filepath.Join(agentipc.Spaces, person())
	}
	managed.room = newStorageRoom(filepath.Dir(vault.Images), openSpace, stateChanges.bump)
	computerRoom.place(filepath.Dir(vault.Images), openSpace, stateChanges.bump)
	station.mu.Lock()
	station.keyCleared = personVault.keyCleared
	station.mu.Unlock()
	// Its wrong tries, kept across the starts of osixia-atoll-agent, and counted by
	// the TPM where there is one (tries.go); without, the file alone.
	// None while the TPM is held (tpm_held.go): no vault opens then, and
	// the file is left as it is.
	var triesCounter monotonic
	noCounter := false
	if tpmHeld {
		log.Printf("vault tries: without the counter of the TPM until the first start is over")
	} else if c, err := tpmcounter.Open("/dev/tpmrm0", tpmcounter.Index); err != nil {
		log.Printf("vault tries: without the counter of the TPM: %v", err)
		noCounter = true
	} else {
		triesCounter = c
	}
	personVault.tries = openTries(filepath.Join(filepath.Dir(*state), "tries.json"), triesCounter)
	personVault.marks = &vaultMarks{dir: filepath.Join(filepath.Dir(*state), "vault-open")}
	if noCounter {
		// A TPM there, or a file counted by it, and no counter: every person
		// waits (tries.go).
		_, statErr := os.Stat("/dev/tpmrm0")
		personVault.tries.CounterUnavailable(!errors.Is(statErr, os.ErrNotExist))
	}
	// The keys of the vaults opened by a PIN, sealed by the TPM
	// (vault_pin.go); a PIN only where the limit of its tries is protected.
	personVault.pins = openPins(filepath.Join(filepath.Dir(*state), "vault-pins.json"), pinTPM(*installation == "iso"))
	// The credentials of the vaults opened by a security key (vault_key.go),
	// which reaches the computer through the USB VM (holdKey, set below),
	// before any space opens too.
	personVault.keys = openKeys(filepath.Join(filepath.Dir(*state), "vault-keys.json"))
	personVault.fido = fido2.New()
	// What passes from the USB VM, from its start (retained.go).
	usbPasses = func() usbvm.Passing {
		return usbPassing(spaceOpen, people.New, bluetoothAllowed)
	}
	// The key of the administrator for the recovery of the vaults
	// (recovery_key.go): with it, their recovery keys are never shown.
	recoveryKey := newAdminRecovery(administrator, vault.Images)
	// On our ISO, the lockout of the TPM follows the administrator code
	// (tpm_lockout.go): the vaults ask again whether a new code is a PIN.
	recoveryKey.lockout = newTPMLockout(*installation == "iso", personVault.pins.Reset)
	// The indexes of its authorization that a cut left to a code gone.
	recoveryKey.tidyLockout()
	// The actions under the administrator code name the person of the
	// session in the audit (ARCHITECTURE.md 13.2); with an MDM, the code
	// changes after each use (ARCHITECTURE.md 12.10).
	administrator.Imputed(person)
	imputation.Store(&administrator)
	recoveryKey.mdmKey = func() []byte { return mdmEncryptionKey(policies, keptOrganizationDir(filepath.Dir(*state))) }
	personVault.recovery, personVault.admin = recoveryKey, administrator
	// And whether the person was let start on this computer (admissions.go):
	// one who had started before this file existed was.
	admitted, err := openAdmissions(filepath.Join(filepath.Dir(*state), "admissions.json"), person,
		func() bool { return administrator.State().Protected }, administrator.Check)
	if err != nil {
		log.Fatal(err)
	}
	admitted.adminClosed = administrator.Closed
	admitted.adminUsed = func(code string) {
		administrator.Audit("admin-person-admitted")
		recoveryKey.used(code)
	}
	recoveryKey.beforeFirst = admitted.keepOpen
	pending, err := openPendingImports(filepath.Join(filepath.Dir(*state), "imports"), served.uid, recoveryKey)
	if err != nil {
		log.Fatal(err)
	}
	pending.vaultImages = vault.Images
	// The offline enrollment by a key (enrollment.go), on a new computer
	// whose kept organization file names an MDM.
	enrolled := enrolledPeople{policies, iso, people, admitted, pending}
	offlineEnrollment.Store(openOfflineEnrollment(context.Background(), filepath.Dir(*state), keptOrganizationDir(filepath.Dir(*state)), enrolled, people.New() && !policies.Managed(), iso))
	// A person the MDM adds since (mdm_addition.go), one a cut interrupted
	// ended first.
	additions := &personAdditions{enrolledPeople: enrolled, policies: policies, path: filepath.Join(filepath.Dir(*state), additionName), changed: stateChanges.bump}
	if err := additions.Resume(context.Background()); err != nil {
		log.Printf("person added by the MDM: %v", err)
	}
	if err := pending.ReconcilePeople(people.Known); err != nil {
		log.Fatal("imports: ", err)
	}
	admitted.pendingExists, admitted.pendingNeeds = pending.Exists, pending.NeedsCode
	admitted.pendingConfirm, admitted.pendingRelock = pending.Confirm, pending.Relock
	admitted.pendingUnlock, admitted.pendingAdminUnlock, admitted.pendingCode = pending.Unlock, pending.UnlockByAdministrator, pending.Rekey
	personVault.imports = pending
	recoveryKey.pending = pending.Any
	// What designates a former key of the administrator, kept after a
	// change of the code (ARCHITECTURE.md 12.10): the tokens of the vaults
	// present and the tickets of the data waiting.
	recoveryKey.tickets = pending.RecoveryPrints
	recoveryKey.token = vaultToken(personVault, people)
	// The seal of what the person may not change alone, in their space
	// (ARCHITECTURE.md 2.1): an unreadable key refuses the start rather
	// than take any file for sealed.
	sealer, err := personaldir.OpenSealer(filepath.Join(filepath.Dir(*state), "seal.key"), filepath.Join(filepath.Dir(*state), "seals.json"))
	if err != nil {
		log.Fatal("seal: ", err)
	}
	pending.sealer = sealer
	pending.imageKeys = func(id string, own catalogtrust.File) []isletfile.Key {
		return trustedKeys(own, policies.Organization(), givenCatalogs(policies.Effective(id)))
	}
	pending.imageUnverified = func(id string) bool { return policies.Effective(id).UnverifiedAccepted(policies.Organization()) }
	pending.imageRevoked = func() []string { return policies.Organization().RevokedKeys }
	// A start of a ticket lets its person in: the administrator who added
	// them typed their code (« Commencer maintenant »).
	if people.fromTicket {
		if err := admitted.Grant(person()); err != nil {
			log.Printf("persons: %v", err)
		}
	}
	locked := func() bool { return person() == "" || personVault.Locked() || admitted.Required() }
	// The computer locked too: the islets get no network nor new device
	// (ARCHITECTURE.md 11.1.3), those they have kept.
	cut := func() bool { return locked() || station.Locked() }
	isletsLocked = cut
	envs := trusted.IDs()
	links := map[string]int{}
	var indices []int
	for _, e := range trusted.Entries() {
		links[e.ID] = e.Index
		indices = append(indices, e.Index)
	}
	// By index, "" for a free one.
	byIndex := make([]string, indices[len(indices)-1]+1)
	for id, index := range links {
		byIndex[index] = id
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	// The stop of the service, apart: after the announce of a shutdown,
	// osixia-atoll-agent waits for it to close the vault (shutdown_vault.go).
	stopped := make(chan os.Signal, 1)
	signal.Notify(stopped, os.Interrupt, syscall.SIGTERM)
	var announced atomic.Bool
	// The announce of the shutdown stops the system VMs at once, the network
	// of the environments closed, instead of after the 30 s logind waits for
	// the lock of libvirtd; the lock of osixia-atoll-agent holds the shutdown back
	// until then. Without logind, the VMs stop with the service.
	shutdown, err := logind.Inhibit(ctx)
	if err != nil {
		log.Print("logind: ", err)
	} else {
		go func() {
			if shutdown.Wait(ctx) {
				log.Print("shutdown announced: stopping the system VMs")
				announced.Store(true)
				cancel()
			}
		}()
	}
	mode := holders.Session
	switch *installation {
	case "session":
	case "iso":
		mode = holders.ISO
	default:
		log.Fatal("--installation must be session or iso")
	}
	// The authenticated disk of our ISO (authenticated_disk.go).
	disks := newDiskState(mode == holders.ISO, newDiskSeal(), func() bool {
		return authenticatedDiskAsked(keptOrganizationDir(filepath.Dir(*state)), policies)
	}, stateChanges.bump)
	// The kernel modules the administrator forbids (blocked_modules.go):
	// on our ISO only, the Linux of an added session being the person's,
	// never one of those our ISO loads before the lock.
	var modules *blockedModules
	var journal *secureJournal
	var retention *journalRetention
	if mode == holders.ISO {
		neededModules = func() (map[string]bool, error) { return readNeededModules(neededModulesPath) }
		modules = &blockedModules{path: blockedModulesPath, names: func() []string { return policies.Computer().ForbiddenModules() }, needed: neededModules}
		modules.apply()
		// The secure journal, when the configuration of the computer turns
		// it on (secure_journal.go): sealed, and copied for the MDM.
		agentExe, _ := os.Executable()
		journal = &secureJournal{on: func() bool { return policies.Computer().SecureJournalOn() }, managed: policies.Managed,
			dir: filepath.Dir(*state), journal: journalDir, machineID: machineIDPath, agentExe: agentExe, run: systemRun,
			auditMarker: systemaudit.Marker, start: startUnit, changed: stateChanges.bump}
		go journal.apply(ctx)
		defer journal.stop()
		// The longest the journal keeps an entry (journal_retention.go).
		retention = newJournalRetention(func() int { return policies.Computer().JournalDays() })
		go retention.apply(ctx)
		// The controllers the computer keeps: the keyboards and mice
		// plugged in behind them alone, authorized as they come
		// (ARCHITECTURE.md 11.6.1, « Quels contrôleurs »).
		go usbvm.KeepInputsOnly(ctx)
	}
	// In an added session, a function confirmed to the computer starts
	// without its VM, as osixia-atoll recover leaves them (ARCHITECTURE.md
	// 13.4): agent.env tells what may run, the confirmed holders what does.
	kept := func(holders.Function) bool { return true }
	promised := func(holders.Function) bool { return false }
	if mode == holders.Session {
		confirmed, err := holders.Confirmed(filepath.Join(filepath.Dir(*state), "holders.json"))
		if err != nil {
			log.Printf("holders: %v", err)
		}
		kept = func(f holders.Function) bool { return confirmed[f] != holders.Computer }
		promised = func(f holders.Function) bool {
			apart, _ := policies.Computer().ImposedFunctionsNow()
			return confirmed[f] == holders.VM || slices.Contains(apart, string(f))
		}
	}
	usb := usbVM(*usbImage, *usbDevices, *usbControllers, served.uid)
	if usb != nil && !kept(holders.USB) {
		usb = nil
	}
	// In an added session, the computer starting with its USB drives all its
	// devices, which a USB VM stopped with osixia-atoll-agent before left
	// unauthorized; while the USB VM is to take them again, chosen by the
	// person or imposed, its keyboards and mice alone (AuthorizeInputs),
	// however long the VM takes. The computer gets the rest back only without
	// an Osixia Atoll session, or once the USB is no longer to go to the VM
	// (freeUSB).
	usbPromised := usb == nil && mode == holders.Session && promised(holders.USB)
	if usb == nil && mode == holders.Session {
		if usbPromised {
			log.Print("holders: USB promised to the USB VM: only the keyboards and mice of the computer meanwhile")
			usbvm.AuthorizeInputs()
		} else {
			usbvm.AuthorizeComputer()
		}
	}
	// The Bluetooth VM takes the adapters the USB VM holds, instead of the
	// host; without the USB VM, no adapter reaches it.
	var bluetoothVM *btvm.Manager
	if usb != nil {
		if bluetoothVM = btVM(*btImage, *btStore, served.uid); bluetoothVM != nil && !kept(holders.Bluetooth) {
			bluetoothVM = nil
		}
		if bluetoothVM != nil {
			usb.BluetoothVM = bluetoothVM
			// Off, whatever the person chose, where the policy imposes it.
			bluetoothVM.SetForbidden(!bluetoothAllowed())
		}
	}
	driver := &vpn.Linux{UID: served.uid32(), Environments: byIndex, Generation: vpn.NFTGeneration}
	extra, err := vpn.ParseExtraLinks(*hostExtraLinks)
	if err != nil {
		log.Fatalf("--host-extra-links: %v", err)
	}
	driver.ExtraLinks = extra
	// The VPN VM and the firewall VM, always (ARCHITECTURE.md 11.6.5): the
	// private networks and the filtering of the islets are never the host's.
	// Without the image of either, the islets run without network.
	tunnelVM := vpnVM(*vpnImage)
	firewallVM := fwVM(*fwImage, indices)
	if tunnelVM == nil || firewallVM == nil {
		log.Print("network: the VPN VM or the firewall VM has no image: the islets run without network")
		tunnelVM, firewallVM = nil, nil
	}
	var networkVM *netvm.Manager
	networkCertificate = openNetworkCertificate(filepath.Dir(*state), policies)
	if tunnelVM != nil {
		// The firewall VM filters the environments, toward the VPN VM: the
		// links of the VPN VM are its own, without address on the host.
		tunnelVM.Joined = true
		driver.Firewall = firewallVM
		// The network VM takes the cards: the uplink of the firewall VM is
		// joined to it, and the host goes out through it too.
		if networkVM = netVM(*netImage, *netCards, *netRelay, *netStore, netRules()); networkVM != nil && !kept(holders.Network) {
			networkVM = nil
		}
		if networkVM != nil {
			// Forbidden, the network adapters of the USB VM stay idle, until
			// osixia-atoll-agent starts again: they need sockets the USB VM gets at
			// its start only.
			if usb != nil && !networkVM.Config.Rules.ForbidRelayed {
				networkVM.Config.USB = true
				usb.Config.NetworkSockets = netvm.USBSockets()
				networkVM.USBReady = usb.SetNetworkReady
			}
			// The computer itself goes out through the firewall VM, as one
			// environment more, at its own index (ARCHITECTURE.md 11.6.3).
			firewallVM.Config.UplinkTo = netvm.FirewallTap
			driver.NetworkVM = true
			driver.Upstream, driver.UplinkAddress = networkVM.Upstream, networkVM.UplinkAddress
			if err := networkVM.Links(ctx); err != nil {
				log.Fatal("could not create the links of the network VM: ", err)
			}
		}
		// In an added session, the firewall VM waits for the Osixia Atoll
		// session (ARCHITECTURE.md 11.6.5), unless the network VM holds the
		// cards already, as after a restart of osixia-atoll-agent in it.
		driver.Asleep = mode == holders.Session && networkVM == nil
		// The captive portal VM goes out through it too, kept to the web
		// (ARCHITECTURE.md 9.4), rather than the user network of QEMU.
		firewallVM.Config.Portal, driver.Portal = true, true
		// The tunnels go to the VPN VM, whose links must exist before the
		// first routing to them.
		if err := tunnelVM.Links(ctx); err != nil {
			log.Fatal("could not create the links of the VPN VM: ", err)
		}
		driver.VM = tunnelVM
	}
	// Without the network VM, the links of a former one, and the route of
	// the host through it, go: the host has its cards again.
	if networkVM == nil {
		netvm.RemoveLinks(ctx, nil)
	}
	// The computer uses the tunnels as the environments while behind the
	// firewall VM, with the network VM; otherwise, the time servers it
	// opened go.
	users := append(slices.Clone(envs), vpn.HostEnvironment)
	if iso {
		driver.TimeServers = func() policy.TimeServers { return policies.Computer().TimeSources() }
	} else if !driver.NetworkVM {
		vpn.ForgetTimeServers(ctx)
	}
	if networkVM != nil {
		driver.Medium, driver.Diagnose = networkVM.Medium, networkVM.Diagnosis
	}
	service, err := vpn.Open(*state, users, driver)
	if err != nil {
		log.Fatal(err)
	}
	service.CaptureChoice = true
	service.HostBehind = driver.NetworkVM
	driver.Wake = service.Wake
	// A presence at the office proved or lost changes the tunnels the
	// responses give, and the place of the delays of the lock.
	service.Changed = func() {
		stateChanges.bump()
		station.placeChanged()
	}
	station.mu.Lock()
	station.present = service.AtOffice
	station.mu.Unlock()
	// A VPN VM that connects or sends another state of its tunnels, a firewall
	// VM that connects: read now, not at the next refresh.
	if tunnelVM != nil {
		tunnelVM.Changed = service.Wake
	}
	if firewallVM != nil {
		firewallVM.Connected = service.Wake
	}
	service.Links = links
	// What the policy imposes on each islet bounds its microphone, its local
	// network and its way out.
	isletPolicies := isletsNow(trusted, func() policy.Policy { return policies.Effective(person()) })
	service.Bounds = lockedBound(networkBound(isletPolicies), cut)
	// And the rights on the private networks, within what it imposes.
	service.Rights = func() vpn.Permissions {
		r := policies.Effective(person()).VPNRightsNow()
		return vpn.Permissions{Manage: r.Manage, Assign: r.Assign, Connect: r.Connect}
	}
	// And the private networks of the organisation it gives, WireGuard by
	// computer; IKEv2 waits for its engine.
	service.Given = func() []vpn.Given { return orgVPNs(policies.Effective(person())) }
	// And whether the page of a captive portal may open (portalPages).
	pages := &portalPages{}
	service.PortalRefused = func() bool { return pages.refused(policies.Effective(person())) }
	if err := service.ReconcileGiven(); err != nil {
		log.Printf("network: private networks of the policy: %v", err)
	}
	// And the private network of the computer itself, from its
	// configuration, with its key sealed by the TPM (computer_vpn.go),
	// before any vault opens.
	computerKey := &computerVPNKey{path: filepath.Join(filepath.Dir(*state), "computer-vpn.key"), tpm: theTPM(), held: tpmHeld}
	service.Computer = func() *vpn.ComputerNet {
		return computerNet(policies.Computer(), policies.ComputerSetBy("computerVpn"), computerKey)
	}
	if err := service.TakeComputer(); err != nil {
		log.Printf("network: private network of the computer: %v", err)
	}
	if driver.Portal {
		service.PortalTap = fwvm.PortalTap
	}
	// The network VM tells how the computer is connected: an environment
	// kept from that way closes at once, not at the next tick, and the
	// tunnels try again at once on another network.
	if networkVM != nil {
		service.MediaChoice = true
		service.PresenceChoice = driver.PresenceChoice()
		networkVM.NetworkChanged = service.NetworkChanged
	}
	// Without it, the NetworkManager of the computer tells the same, while
	// the computer keeps its cards (hostnm); started once who holds the
	// network is known, below.
	hostNetwork := &hostnm.Watcher{}
	hostHasNM := holders.ComputerFiles{Root: "/"}.NetworkManager()
	if networkVM == nil && hostHasNM {
		service.MediaChoice = true
		driver.Medium, driver.Diagnose, driver.UplinkAddress = hostNetwork.Medium, hostNetwork.Diagnosis, hostNetwork.Address
	}
	// Initial rules and taps must exist before any guest socket or user API.
	if err := driver.Apply(ctx, nil); err != nil {
		log.Fatal("could not install initial network isolation: ", err)
	}
	if firewallVM != nil {
		// The taps of the environments exist: each joins its link to the
		// firewall VM, which leads nowhere until the VM runs.
		if err := firewallVM.Links(ctx); err != nil {
			log.Fatal("could not join the links of the firewall VM: ", err)
		}
	}
	if err := vpn.EnableForwarding(); err != nil {
		log.Fatal(err)
	}
	// The system VMs, the network VM, the USB VM and the Bluetooth VM
	// changing hands while osixia-atoll-agent runs (ARCHITECTURE.md 11.6.5). The
	// firewall VM answers the DHCP and DNS of the environments.
	vms := &stack{ctx: ctx, service: service, driver: driver, trusted: trusted,
		netImage: *netImage, netStore: *netStore, rules: func() netvm.Rules { return netRules() }, bluetoothAllowed: bluetoothAllowed,
		usbImage: *usbImage, usbDevices: *usbDevices, uid: served.uid, btImage: *btImage, btStore: *btStore, iso: mode == holders.ISO}
	if hostHasNM {
		vms.hostMedium, vms.hostDiagnose, vms.hostAddress = hostNetwork.Medium, hostNetwork.Diagnosis, hostNetwork.Address
		vms.hostMediaChoice = true
	}
	// A space opened or closed, the configuration of the computer changed:
	// what passes from the USB changes at once. The lid closed: the first
	// keyboard is considered, on the sockets the computer keeps too.
	recheckUSB := func() {
		vms.USB().Recheck()
		keptInputs.Load().Recheck()
	}
	lidMoved := func() {
		recheckUSB()
		if f := downloadLater.Load(); f != nil {
			(*f)()
		}
	}
	lidChanged.Store(&lidMoved)
	// The network card of a device lent goes to the network VM (lend.go).
	networkNow := vms.Network
	lendNetwork.Store(&networkNow)
	// The captive portal test of the policy, for the NetworkManager of the
	// computer too.
	connectivity := &hostConnectivity{on: mode == holders.ISO}
	if err := connectivity.apply(ctx, vms.rules()); err != nil {
		log.Printf("captive portal test of the computer: %v", err)
	}
	// Who holds each function, set further down; the diagnostics read it.
	var holding *holders.Holders
	wanted := func(f holders.Function) bool { return holding != nil && holding.Holder(f) == holders.VM }
	// The security key of a vault, on the side that holds the USB
	// (vault_key_reach.go); the VM until holding is known.
	reach := &keyReach{usb: vms.USB, class: "/sys/class/hidraw", usbDevices: "/sys/bus/usb/devices", holder: func() holders.Holder {
		if holding == nil {
			return holders.VM
		}
		return holding.Holder(holders.USB)
	}}
	personVault.keyPresence, personVault.holdKey, personVault.keysInIslets = reach.presence, reach.hold, reach.inIslets
	personVault.keyElsewhere, personVault.keyDown = reach.elsewhere, reach.down
	// The files of the keys, read on the computer while it holds the USB
	// (computer_files.go), by the USB VM otherwise.
	keysOfComputer := newComputerFiles()
	computerKeyFiles := func() storageFiles {
		if reach.holder() != holders.Computer {
			return nil
		}
		return keysOfComputer
	}
	if err := os.MkdirAll(filepath.Dir(*socket), 0755); err != nil {
		log.Fatal(err)
	}
	// Only a stale root-owned socket may be replaced.
	if info, err := os.Lstat(*socket); err == nil {
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 || info.Mode()&os.ModeSocket == 0 {
			log.Fatal("unsafe existing socket")
		}
		if c, err := net.DialTimeout("unix", *socket, time.Second); err == nil {
			c.Close()
			log.Fatal("osixia-atoll-agent already running")
		}
		if err := os.Remove(*socket); err != nil {
			log.Fatal(err)
		}
	}
	l, err := net.Listen("unix", *socket)
	if err != nil {
		log.Fatal(err)
	}
	defer l.Close()
	if err := os.Chown(*socket, 0, served.gid); err != nil {
		log.Fatal(err)
	}
	// Reserve before serving any session, even if USB is currently off.
	firstAgent := claimFirstKeyboard(filepath.Dir(*socket))
	// The captive portal VM, piloted here (ARCHITECTURE.md 9.4).
	portal := &portalVM{applied: applied, sessionUID: served.uid32(), locked: locked, refused: service.PortalRefused, budget: managed.budget,
		setBy: func() string {
			if policies.Effective(person()).PortalPagesAllowed() {
				return ""
			}
			return policies.SetBy(person(), "portalPages")
		}}
	portal.setPages = func(ctx context.Context, allow bool) error {
		if err := pages.set(policies.Effective(person()), allow); err != nil {
			return err
		}
		if portal.refused() {
			go portal.closeIfRefused()
		}
		return agentipc.Explain("portal: pages", "Le réglage est enregistré, mais le réseau n’a pas pu le suivre. Réessayez.", service.PolicyChanged(ctx))
	}
	portal.network = func() netvm.PortalNetwork {
		if m := vms.Network(); m != nil {
			return m.PortalNetwork()
		}
		return hostNetwork.PortalNetwork()
	}
	portal.detected = func() bool {
		if netRules().PortalURL == "" {
			return false
		}
		if m := vms.Network(); m != nil {
			return m.PortalDetected()
		}
		return hostNetwork.PortalPossible()
	}
	portal.pending = func() bool {
		m := vms.Network()
		return netRules().PortalURL != "" && m != nil && m.PortalPending()
	}
	portal.check = func(ctx context.Context) {
		if m := vms.Network(); m != nil {
			m.CheckConnectivity(ctx)
		} else if hostNetwork.CheckConnectivity(ctx) && ctx.Err() == nil && vms.Network() == nil {
			portal.probe.Add(1)
			stateChanges.bump()
		}
	}
	deviceAccess, err := openDeviceAccess(personaldir.Closed{})
	if err != nil {
		log.Fatal("device access configuration: ", err)
	}
	deviceAccess.given = applied
	deviceAccess.islets = isletPolicies
	deviceAccess.owns = func(id string) bool { return trusted.Owned(id, person()) }
	deviceAccess.admitted = func() bool { return !locked() && station.phaseNow() == agentv1.StationLock_PHASE_UNSPECIFIED }
	deviceAccess.captures = service.CaptureAllowed
	managed.speakers = deviceAccess
	go deviceAccess.followSound(ctx, stateChanges)
	// The displays of the islets and of the portal, for the account: on our
	// ISO, once it is bound.
	var stopDisplays []func()
	defer func() {
		for _, stop := range stopDisplays {
			stop()
		}
	}()
	// And the socket of the guest gateway, given once the guest agent
	// channels of the others are taken back (managed.listen,
	// guest_gateway.go).
	listenDisplays := func(a servedAccount) {
		stopDisplays = append(stopDisplays, managed.listen(a.gid, person, func() bool { return !locked() }, station))
		if stop, err := portal.listen(a.gid, func() bool { return !locked() }); err != nil {
			log.Printf("portal: display: %v", err)
		} else {
			stopDisplays = append(stopDisplays, stop)
		}
		openGuestGateway(a.uid)
	}
	if !iso {
		listenDisplays(served)
	}
	// The directory of the person, before the interface reads anything of
	// theirs (ARCHITECTURE.md 2.1). Without it, the interface keeps nothing
	// of the person, and the agent still protects the computer.
	prepare := func() {
		if err := preparePerson(agentipc.People, 0, served.uid, served.gid); err != nil {
			log.Print("directory of the person: ", err)
		}
	}
	if id := person(); id != "" && !iso {
		prepare()
	}
	// The copies of images an interruption left.
	isletimages.Clean(isletimages.Images)
	if err := os.Chmod(*socket, 0660); err != nil {
		log.Fatal(err)
	}
	// The rules of the person for the devices, which decide their
	// attachment to the islets (ARCHITECTURE.md 10.4).
	deviceRuleStore, err := openDeviceRules(personaldir.Closed{}, func(id string) bool { _, ok := trusted.Index(id); return ok })
	if err != nil {
		log.Fatal("device rules: ", err)
	}
	// The creation session of an islet sends and receives nothing.
	fileSending, err := openFileSends(personaldir.Closed{}, slices.DeleteFunc(slices.Clone(envs), func(e string) bool { return e == agentipc.BuilderEnvironment }), served.uid)
	if err != nil {
		log.Fatal("file sending configuration: ", err)
	}
	fileSending.managed = managed
	// Before the islets start: their QEMU listens for their files ports there.
	clipboardSending, err := openClipboardSends(personaldir.Closed{}, fileSending.envs, served.uid)
	if err != nil {
		log.Fatal("clipboard configuration: ", err)
	}
	clipboardSending.dialURL = fileSending.reserveURL
	// The rules of the sends, bounded by the policy that applies.
	fileSending.applied, clipboardSending.applied = applied, applied
	// And the lending of a device to the computer (lend.go).
	lendPolicy.Store(&applied)
	// And the share of each islet the policy names.
	fileSending.islets, clipboardSending.islets = isletPolicies, isletPolicies
	// And the archipelagos: nothing passes between two that may not stay
	// open together.
	islands := openArchipelagos(personaldir.Closed{})
	islands.applied, islands.names = applied, isletNames(trusted)
	fileSending.cohabit, clipboardSending.cohabit = islands.cohabit, islands.cohabit
	// Nor does an islet open while one it may not stay open with is in
	// memory (ARCHITECTURE.md 10.2).
	managed.cohabit = islands.cohabit
	islands.changed = func() {
		fileSending.recheck()
		clipboardSending.separated()
	}
	// The rules of the devices too, for every islet and the Bluetooth.
	deviceRuleStore.given = func() *policy.Setting[devices.Rules] { return applied().DevicesNow() }
	// And those of each islet the policy names.
	deviceRuleStore.isletsGiven = func() func(id string) *policy.Setting[policy.IsletDevices] {
		of := isletPolicies()
		return func(id string) *policy.Setting[policy.IsletDevices] { return of(id).DevicesNow() }
	}
	deviceRuleStore.islets = trusted.IDs
	bluetoothLocked := func() bool { return station.phaseNow() != agentv1.StationLock_PHASE_UNSPECIFIED }
	if bluetoothVM != nil {
		bluetoothVM.Locked = bluetoothLocked
		bluetoothVM.Refuse = bluetoothRefuse(deviceRuleStore, spaceOpen)
	}
	if err := prepareFilesPorts(clipboard.Sockets, served.uid); err != nil {
		log.Fatal("clipboard sockets: ", err)
	}
	// The private catalogs the policy of the person served gives her
	// (catalogs.go), their tokens in her space, open.
	givenCatalogTokens := newGivenTokens()
	servedGiven := servedCatalogs{person: person, policy: policies.Effective, store: policies, open: spaceOpen, tokens: givenCatalogTokens}
	// The import of the computer, for an organization file taken at the
	// welcome screen; set below.
	var organizationTransfers atomic.Pointer[policyTransfer]
	// The system VMs that go down while wanted, and come back, written in
	// the journal (secure_journal.go).
	go watchSystemVMs(ctx, map[string]func() agentv1.DiagnosticState{
		"usbvm": func() agentv1.DiagnosticState { return diagnosticState(vms.USB()) },
		"vpnvm": func() agentv1.DiagnosticState { return diagnosticState(vms.Tunnel()) },
		"fwvm":  func() agentv1.DiagnosticState { return diagnosticState(vms.Firewall()) },
		"netvm": func() agentv1.DiagnosticState { return diagnosticState(vms.Network()) },
	})
	// The certificate of the computer for its own private network, given in
	// its configuration, applied as any change of it; set below.
	var computerConfigured atomic.Pointer[func()]
	networks := withComputerCertificate(service.Call, service, computerKey, func() {
		if apply := computerConfigured.Load(); apply != nil {
			(*apply)()
		}
	})
	// And its key, changed at the request of the administrator.
	networks = withComputerKey(networks, service, policies, computerKey, cut)
	certified := func(call func(context.Context, *agentv1.Request) *agentv1.Response) func(context.Context, *agentv1.Request) *agentv1.Response {
		return withNetworkCertificate(call, networkCertificate, func() storageFiles { return keysSide(vms.USB(), computerKeyFiles) },
			func() bool { return policies.Effective(person()).AsksNetworkCertificate() }, cut)
	}
	call := withClipboardSends(withFileSends(withDiagnostics(withNetwork(certified(withDeviceAccess(withOrganizationFile(withUSB(networks, vms.USB, computerKeyFiles, func(id string) bool { _, ok := trusted.Index(id); return ok }, service.OrgRequest, managed, person, station), vms.USB, computerKeyFiles, keptOrganizationDir(filepath.Dir(*state)), policies, organizationTransfers.Load, people.New, servedGiven), vms.USB, deviceAccess)), vms.Network, vms.rules, personalFiles), vms.USB, vms.Tunnel, vms.Firewall, vms.Network, func() bool { return wanted(holders.USB) }, func() bool { return wanted(holders.Network) }, managed.libvirtRefused), fileSending), clipboardSending)
	battery := newBatteryGuard(func() policy.BatteryRules { return policies.Computer().Battery() }, stateChanges.bump)
	updates := systemOperations{changed: stateChanges.bump}
	if iso {
		updates.planned = plannedSource(filepath.Join(filepath.Dir(*state), filepath.Base(installmedia.UpdateSourceFile)))
	}
	battery.onLow = updates.stopTransfer
	battery.energy = newEnergy(applied, stateChanges.bump)
	followUPS := battery.UpdateUPS
	usbUPS.Store(&followUPS)
	go battery.energy.run(ctx)
	call = updates.wrap(ctx, call, iso, spaceOpen, vms.USB, func() []string { return policies.Organization().RevokedKeys }, battery.isLow, policies.ShownComputer, applied)
	call = withHostNetwork(call, vms.Network, hostNetwork)
	// The pairing agent of BlueZ while the computer keeps its Bluetooth,
	// during an Osixia Atoll session (ARCHITECTURE.md 10.4); started once
	// who holds the Bluetooth is known, below.
	hostBluetooth := &hostbt.Agent{Locked: bluetoothLocked, Refuse: bluetoothRefuse(deviceRuleStore, spaceOpen)}
	call = withHostBluetooth(call, hostBluetooth)
	// The last layout of the screens, on our ISO (displays.go).
	call = withDisplays(call, &displays{path: filepath.Join(filepath.Dir(*state), "displays.json")}, *installation == "iso")
	call = withDeviceRules(call, vms.USB, deviceRuleStore)
	call = withArchipelagos(call, islands)
	// The catalogs of islets trusted beside those preinstalled: in the space
	// of the person, sealed (ARCHITECTURE.md 12.9).
	catalogs := newOwnCatalogs()
	// Islets added and removed while it runs, one at a time.
	islet := &islets{images: isletimages.Images, session: served.uid, person: person, keeper: imageKeeper{changed: stateChanges.bump},
		initialImages: policies.WithInitialImages,
		allowed:       func() bool { return !applied().IsletChangesRefused() && administrator.Allowed() }, trusted: trusted, network: service, firewall: firewallVM, files: fileSending, clipboard: clipboardSending,
		keys: func() []isletfile.Key {
			return trustedKeys(catalogs.File(), policies.Organization(), servedGiven.given())
		},
		commonKeys:   func() []isletfile.Key { return commonCatalogKeys(policies.Organization()) },
		verifiedOnly: func() bool { return !applied().UnverifiedAccepted(policies.Organization()) },
		revokedKeys:  func() []string { return policies.Organization().RevokedKeys },
		applied:      applied, consumeInitial: consumeInitialSettings(policies, trusted, person, stateChanges.bump),
		computer: policies.Computer,
		devices:  deviceRuleStore, archipelagos: islands,
		deleteTap: func(ctx context.Context, index int) error {
			return exec.CommandContext(ctx, "/usr/sbin/ip", "link", "delete", "dev", vpn.Tap(index)).Run()
		},
	}
	islet.updates = &isletUpdates{state: isletupdate.OpenState(filepath.Join(filepath.Dir(*state), "islet-updates.json")), session: served.uid, started: time.Now()}
	islet.updates.systemRequired = iso
	var goBack *systemReturn
	if iso {
		goBack = newSystemReturn(&updates, islet.updates, policies.ShownComputer, person, stateChanges.bump)
		updates.returning = func() bool { return islet.updates.state.Boot().Returning() }
		updates.withheld = withheldSystem(islet.updates, administrator)
		islet.updates.copied = func(version string, whole bool) bool {
			return copiedFor(filepath.Dir(*state), version, islet.updates.runningVersion, whole)
		}
		islet.updates.uncopied = func(version string) bool { return trialUncopied(filepath.Dir(*state), version) }
		managed.install = newSystemInstall(islet.updates.state, policies.Computer, stateChanges.bump)
		vms.clockSet = managed.install.wake
		// The copy of the state goes with the version it is of: this one
		// confirmed, or the other slot given to a next one.
		islet.updates.confirmed = func() {
			settleStateOf(filepath.Dir(*state), islet.updates.runningVersion)
			if !stateAside(filepath.Dir(*state)) {
				administrator.ReleaseFloors()
			}
		}
		islet.updates.restorePrepared(ctx, policies.Organization().RevokedKeys)
		if entries, err := os.ReadDir(bootDir); err == nil {
			forgetOther(filepath.Dir(*state), entries, islet.updates.runningSlot)
		}
		// Recorded, then published for its trial at the next boot,
		// whatever the shutdown (ARCHITECTURE.md 13.3, « Prise d’effet »).
		updates.ready = func(m installmedia.Manifest) error {
			current, err := runningSystemSlot()
			if err != nil {
				return err
			}
			forgetStateOf(filepath.Dir(*state))
			if err = forgetUncopied(filepath.Dir(*state)); err != nil {
				return err
			}
			if err = islet.updates.state.Ready(m.Version, m.Commit, map[string]string{"a": "b", "b": "a"}[current]); err != nil {
				return err
			}
			return islet.updates.publishPrepared(ctx)
		}
	}
	updates.schedule = islet.updates.scheduleSystem
	// The lid closed and nobody at work, the download of the system waits
	// for the unlock (ARCHITECTURE.md 11.1.3), unless its oldest age is
	// reached.
	updates.away = func() bool { return station.LidAside() && !islet.updates.overdue(policies.Computer()) }
	downloadWaits := updates.deferDownload
	downloadLater.Store(&downloadWaits)
	call = withSystemReturn(call, goBack, spaceOpen)
	required := &requiredRetries{changed: stateChanges.bump}
	// The exchanges with the MDM (mdm_exchange.go), run once everything they
	// apply to is there.
	mdm := openMDMClient(&mdmClient{transport: fetchMDMTransport{}, policies: policies,
		organizationDir: keptOrganizationDir(filepath.Dir(*state)), path: filepath.Join(filepath.Dir(*state), mdmExchangeName),
		identity: func() (*enrollment.Identity, error) { return offlineEnrollment.Load().Identity() },
		sources: mdmStateSources{iso: iso, policies: policies, people: people, islets: trusted.Entries, erased: trusted.Erased,
			adminCode: func() bool { return administrator.State().Protected }, adminCodeID: administrator.CodeID,
			seal: newDiskSeal(), firmware: firmware.System, osRelease: "/usr/lib/os-release",
			systemImages: map[mdmreportv1.SystemVm]string{
				mdmreportv1.SystemVm_SYSTEM_VM_NETWORK: *netImage, mdmreportv1.SystemVm_SYSTEM_VM_FIREWALL: *fwImage,
				mdmreportv1.SystemVm_SYSTEM_VM_VPN: *vpnImage, mdmreportv1.SystemVm_SYSTEM_VM_USB: *usbImage,
				mdmreportv1.SystemVm_SYSTEM_VM_BLUETOOTH: *btImage},
			install: managed.install.State, published: trialPublished, bootID: bootID, disk: filepath.Dir(*state), journal: output.Last,
			authenticated: disks, networkCertificate: networkCertificate, computerKey: computerKey, returned: returned, now: time.Now},
		erasedGiven: trusted.ErasedGiven, code: recoveryKey, journal: journal, additions: additions,
		searchUpdates: func() {
			if err := islet.updates.state.SearchAsked(time.Now()); err != nil {
				log.Printf("MDM: search of updates not brought forward: %v", err)
				return
			}
			stateChanges.bump()
		}})
	if iso {
		mdm.sources.updates = islet.updates.state
	}
	recoveryKey.afterUse = mdm.codeUsed
	followNetwork := func(m *netvm.Manager) {
		m.InternetRestored = func() {
			islet.updates.internetRestored()
			mdm.internetRestored()
		}
		m.NetworkChanged = func() {
			service.NetworkChanged()
			// A local catalog, or the MDM, can be reachable without Internet.
			if m.Medium() != "" && !m.PortalDetected() {
				required.online()
				mdm.networkChanged()
			}
		}
		m.Changed = func() {
			portal.networkChanged()
			stateChanges.bump()
		}
	}
	if networkVM != nil {
		followNetwork(networkVM)
	}
	// The images no islet stands on any more, left by a removal or an
	// update interrupted.
	islet.pruneImages()
	releaseImages = func(prints ...string) { go islet.releaseImages(prints...) }
	managed.privateSpace = func(person string) (string, error) { return islet.privateSpace(person) }
	managed.prepared = islet.updates.state.Prepared
	managed.revokedKeys = islet.revocations
	managed.beginSwitch = islet.updates.state.Begin
	managed.finishSwitch = islet.updates.state.Switched
	managed.checkVersionChange = islet.updates.state.Check
	managed.withdrawRenewal = islet.updates.state.WithdrawRenewal
	managed.restoreSealer = sealer
	islet.managed = managed
	// The lifecycle of the islets, followed by events for the interface.
	go managed.watchLifecycle(ctx, person, stateChanges.bump)
	go managed.watchGuestEvents(ctx, person, stateChanges.bump)
	go managed.watchMemoryKills(ctx, person, stateChanges.bump, disks.watch())
	islet.createManaged = func(ctx context.Context, e envlist.Entry, reference string) error {
		if locked() || person() != e.Person {
			return personaldir.ErrClosed
		}
		images, references := islet.referenceDirectory(e.Image), islet.referenceDirectory(reference)
		if err := checkNewInstance(images, e.Image, references, reference, islet.revocations()); err != nil {
			return err
		}
		if err := islet.inspectImage(ctx, e.Person, images, e.Image); err != nil {
			return err
		}
		if d := managed.registered(e.ID); d != nil {
			// Not yet bound when its first check failed; a registration
			// the list does not record as begun for this islet is never
			// taken over (removeUnbound purges it).
			if d.owner != e.Person || e.DomainUUID != "" && d.uuid != e.DomainUUID || e.DomainUUID == "" && !e.Defining {
				return errors.New("managed domain registration changed")
			}
			d.op.Lock()
			defer d.op.Unlock()
			return managed.prepare(ctx, e.ID, d)
		}
		// Written before anything is made, so that a removal finds what an
		// interruption may leave (ARCHITECTURE.md 12.10).
		if err := trusted.BeginDefine(e.ID, e.Person); err != nil {
			return err
		}
		uuid, err := defineManagedCatalogueIslet(ctx, e, islet.keys(), served.uid32(), images,
			reference, references, islet.revocations)
		if err != nil {
			return err
		}
		if reference != e.Image {
			if err := trusted.SetReference(e.ID, e.Person, reference); err != nil {
				return err
			}
		}
		// Once defined, the islet stays registered: a failed check leaves
		// it unavailable, checked again on its next request.
		if err := managed.register(e.ID + "=" + uuid + "=" + e.Person); err != nil {
			return err
		}
		d := managed.registered(e.ID)
		d.op.Lock()
		defer d.op.Unlock()
		return managed.prepare(ctx, e.ID, d)
	}
	islet.checkUnmade = managed.checkUnmade
	islet.managedByMDM = policies.Managed
	islet.removeManaged = func(ctx context.Context, e envlist.Entry) error {
		if e.DomainUUID == "" {
			return managed.removeUnbound(ctx, e, served.uid32())
		}
		return managed.removeDomain(ctx, e, served.uid32())
	}
	// The islets the policy refuses, or brought and no longer imposes
	// (ARCHITECTURE.md 8.5), noted at each change of a policy, for each person.
	leaving := newWithdrawals()
	islet.withPresence = policies.WithPresence
	leaving.trusted, leaving.person, leaving.confirm = trusted, person, islet.confirmWithdrawal
	leaving.open = func() bool { return !locked() && spaceOpen() && leaving.read.Load() }
	leaving.work, leaving.changed = station.beginWork, stateChanges.bump
	mdm.sources.waits = leaving.waitsFor
	leaving.close = func(ctx context.Context, id string) error {
		return managed.closeWithdrawn(ctx, station, id, managed.closeTime(id, trusted, applied()))
	}
	leaving.erase = func(ctx context.Context, id string) error {
		if err := islet.removeWithdrawn(ctx, id); err != nil {
			return err
		}
		islet.pruneImages()
		managed.room.wake()
		return nil
	}
	policies.OnPresenceLifted(recordLifted(trusted, leaving.wake))
	go leaving.run(ctx)
	call = withIslets(call, islet)
	call = required.follow(call, person)
	call = withCatalogs(call, catalogs, func() bool { return !applied().IsletChangesRefused() }, policies.Organization, servedGiven)
	// The public name of the computer, which the network and the Bluetooth
	// devices around see (ARCHITECTURE.md 8.4), from the start: that of the
	// configuration of the computer, the neutral one without.
	adapters := &publicname.Adapters{}
	public := &publicNames{bluetooth: adapters, name: func() string {
		if n := policies.Computer().PublicName; n != nil {
			return n.Value
		}
		return ""
	}}
	// With the Bluetooth VM, the name goes to its adapter too.
	// The Bluetooth VM of the moment too, which gets the name before it starts.
	public.bluetooth = bothNames{adapters, bluetoothNames{vms}}
	deviceRuleStore.changed = func() {
		if bt := vms.Bluetooth(); bt != nil {
			bt.Recheck()
		}
	}
	// The devices given to the islets, judged again at each inventory of the
	// USB VM, apart: it holds its lock.
	listed := follow(ctx, func() {
		deviceRuleStore.relisted()
		deviceAccess.recheck(usbOfTheMoment{vms.USB})
	})
	usbListed.Store(&listed)
	vms.bluetoothMoved = hostBluetooth.Wake
	vms.onBluetooth = func(bt *btvm.Manager) {
		if bt != nil {
			bt.Locked = bluetoothLocked
			bt.Refuse = bluetoothRefuse(deviceRuleStore, spaceOpen)
			// And the devices of the person, their space open.
			if space != nil {
				bt.Reload(space.Files())
			}
			bt.Set(public.name())
		}
	}
	// The network VM of the moment; a new one gets the name before it starts.
	public.network = networkNames{vms}
	vms.networkMoved = func() {
		hostNetwork.Wake()
		portal.networkChanged()
	}
	vms.onNetwork = func(m *netvm.Manager) {
		if m == nil {
			return
		}
		followNetwork(m)
		if err := m.SetHostname(publicname.Hostname(public.name())); err != nil {
			log.Printf("public name: network: %v", err)
		}
		// And the Wi-Fi networks of the person, their space open.
		if space != nil {
			if err := m.Reload(space.Files()); err != nil {
				log.Printf("network VM: Wi-Fi of the person: %v", err)
			}
		}
	}
	public.apply()
	go adapters.Watch(ctx)
	call = withBluetooth(call, vms.Bluetooth, deviceRuleStore.bluetoothRefusal, bluetoothLocked)
	call = withRetained(call, retainedInputs, person, spaceOpen, vms.Bluetooth)
	// Who holds each function, the computer or its system VM (ARCHITECTURE.md
	// 11.6.5): as osixia-atoll-agent started.
	started := map[holders.Function]holders.Holder{}
	for f, running := range map[holders.Function]bool{holders.Network: networkVM != nil, holders.USB: usb != nil, holders.Bluetooth: bluetoothVM != nil} {
		started[f] = holders.Computer
		if running {
			started[f] = holders.VM
		}
	}
	checks := newAbilities(holderImages{holders.Network: *netImage, holders.USB: *usbImage, holders.Bluetooth: *btImage},
		fixedHolders(networkVM != nil && networkVM.Config.USB, tunnelVM == nil), *usbControllers)
	vms.cards = checks.cards
	vms.controllers = checks.controllers
	holding, err = holders.Open(filepath.Join(filepath.Dir(*state), "holders.json"), mode, vms, checks.get, started)
	if err != nil {
		log.Fatal("holders: ", err)
	}
	// The NetworkManager of the computer, while it keeps its cards: a change
	// of network has the tunnels try again at once, and the policy of the
	// person applies there as in the network VM, during an Osixia Atoll
	// session with the space open; outside, the other desktop of the Linux
	// keeps its network as it is (ARCHITECTURE.md 11.6.5).
	if hostHasNM {
		hostNetwork.Enforce = func() (netvm.Rules, bool) {
			if vms.Network() != nil || !holding.SessionOpen() || !spaceOpen() {
				return netvm.Rules{}, false
			}
			return netRules(), true
		}
		hostNetwork.Listed = stateChanges.bump
		hostNetwork.Changed = func(restored bool) {
			if vms.Network() == nil {
				portal.networkChanged()
				service.NetworkChanged()
				if hostNetwork.Connected() {
					required.online()
					mdm.networkChanged()
				}
				if restored {
					islet.updates.internetRestored()
					mdm.internetRestored()
				}
				stateChanges.bump()
			}
		}
		go hostNetwork.Run(ctx)
	}
	if checks.files.BlueZ() {
		hostBluetooth.Enabled = func() bool { return vms.Bluetooth() == nil && holding.SessionOpen() }
		hostBluetooth.Forbidden = func() bool { return spaceOpen() && !bluetoothAllowed() }
		go hostBluetooth.Run(ctx)
	}
	// The isolation the configuration of the computer imposes: the
	// functions of each group locked on their VMs, or on the computer
	// (ARCHITECTURE.md 11.6.5); moved at once when it changes, at the start only by the next
	// reconciliation (an added session not claimed yet must not give its
	// functions back early).
	isolation := func(move bool) {
		p := policies.Computer()
		holding.SetLockedBy(policies.ComputerSetBy("isolation"))
		apart, computer := p.ImposedFunctionsNow()
		changed := false
		// What it only proposes: when the person has not chosen.
		defaults := p.IsolationDefaults()
		for _, f := range holders.Functions {
			var want holders.Holder
			switch {
			case slices.Contains(apart, string(f)):
				want = holders.VM
			case slices.Contains(computer, string(f)):
				want = holders.Computer
			}
			if holding.Locked(f) != want {
				holding.Lock(f, want)
				changed = true
			}
			var proposed holders.Holder
			for g, fs := range policy.ProtectionGroups {
				if isolated, ok := defaults[g]; ok && slices.Contains(fs, string(f)) {
					proposed = holders.Computer
					if isolated {
						proposed = holders.VM
					}
				}
			}
			holding.SetDefault(f, proposed)
		}
		if changed {
			log.Printf("holders: isolation imposed by the computer: apart %v, on the computer %v", apart, computer)
			if move {
				go holding.Reconcile(ctx)
			}
		}
	}
	isolation(false)
	// No sleep of the computer while Osixia Atoll is in use: always on our
	// ISO, in an added session while its session is open.
	if mode == holders.ISO {
		station.SetActive(ctx, true)
	}
	// The start screen left alone (start_off.go), set below: someone in, it
	// waits no more.
	var startScreen atomic.Pointer[startScreenGuard]
	// The Osixia Atoll session opened or closed, or left (withHolders),
	// followed in order, as logind knows it now: in an added session, the
	// firewall VM starts before the functions go to their VM, and stops
	// once they are back with the computer (ARCHITECTURE.md 11.6.5).
	sessionMoved := make(chan struct{}, 1)
	moveSession := func() {
		select {
		case sessionMoved <- struct{}{}:
		default:
		}
	}
	sessions, err := logind.FollowSessions(ctx, served.uid32(), func(open bool) {
		if g := startScreen.Load(); open && g != nil {
			g.SessionOpened()
		}
		moveSession()
		if mode == holders.Session {
			go station.SetActive(ctx, open)
		}
	})
	// In an added session, the vault closes with the last Osixia Atoll
	// session (session_vault.go); the islets are told as by withVault, once
	// set below.
	var vaultChangedLater atomic.Pointer[func()]
	var sessionIsletsClose atomic.Pointer[func(context.Context)]
	sessionEnd := &sessionVault{
		closeIslets: func(ctx context.Context) {
			if f := sessionIsletsClose.Load(); f != nil {
				(*f)(ctx)
			}
		},
		known: sessions.Known, begin: station.beginWork, open: personVault.open.Load,
		close:  func(ctx context.Context) error { return personVault.closeFor(ctx, closeSessionEnd) },
		locked: personVault.Locked,
		changed: func() {
			if f := vaultChangedLater.Load(); f != nil {
				(*f)()
			}
		},
	}
	// Another account on the screen (ARCHITECTURE.md 6.2): refused while an
	// Osixia Atoll session of the account served counts, even in the
	// background, or its vault is open; once neither, the agent ends, and
	// starts again for that account. Checked when the screen changes, and
	// when a session of the account served ends.
	otherOnScreen := func() {}
	if !iso {
		check := make(chan struct{}, 1)
		otherOnScreen = func() {
			select {
			case check <- struct{}{}:
			default:
			}
		}
		go func() {
			defer seat.Close()
			for seat.Wait(ctx) {
				otherOnScreen()
			}
			if ctx.Err() == nil {
				log.Print("logind: the screen is no longer followed, the account served stays")
			}
		}()
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case <-check:
				}
				uid, ok, err := seat.Active(ctx)
				if err != nil {
					log.Print("logind: session on the screen: ", err)
					continue
				}
				if !ok || int(uid) == served.uid {
					continue
				}
				// The vault as the service tells now: one left open by an
				// earlier osixia-atoll-agent is not known yet at the start.
				personVault.State(ctx)
				if sessions.Known() || personVault.open.Load() {
					log.Printf("account %d on the screen refused: the Osixia Atoll session of account %d is still open", uid, served.uid)
					continue
				}
				otherAccount.Store(true)
				cancel()
				return
			}
		}()
		otherOnScreen()
	}
	if mode == holders.Session {
		sessions.OnEnded(func() {
			sessionEnd.ended(ctx)
			otherOnScreen()
		})
	}
	// On our ISO, the session of the person that ends restarts the computer
	// (ARCHITECTURE.md 11.1.2), once the islets are closed (turnOff, set
	// below, before the sessions are followed).
	var personSessionEnded atomic.Pointer[func()]
	if mode == holders.ISO {
		sessions.OnEnded(func() {
			if f := personSessionEnded.Load(); f != nil {
				(*f)()
			}
		})
	}
	if err != nil {
		// Without logind, no session is seen: the computer keeps every
		// function an added session gives it.
		log.Print("logind sessions: ", err)
	} else {
		go sessions.Run(ctx)
	}
	freeUSB := func(open bool) {
		if usbPromised && usbFreed(open, holding.Holder(holders.USB), holding.Kept(holders.USB)) {
			usbPromised = false
			log.Print("holders: the USB is no longer promised to the USB VM: the computer drives all its devices")
			usbvm.AuthorizeComputer()
		}
	}
	// A session claimed again at the restart of osixia-atoll-agent is known
	// within seconds: none before sessionGrace is not yet none.
	settled := time.Now().Add(sessionGrace)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-sessionMoved:
			}
			open := sessions.Known()
			if open {
				settled = time.Time{}
			}
			if open && mode == holders.Session {
				vms.wakeFirewall(ctx)
			}
			holding.SetSession(ctx, open)
			if !open && mode == holders.Session {
				// After any giving back in progress, as when the session is
				// left (withHolders).
				holding.Reconcile(ctx)
				vms.sleepFirewall(ctx)
			}
			hostNetwork.Wake()
			hostBluetooth.Wake()
			if mode == holders.Session {
				if err := connectivity.setOn(ctx, open, vms.rules()); err != nil {
					log.Printf("captive portal test of the computer: %v", err)
				}
			}
			if open || !time.Now().Before(settled) {
				freeUSB(open)
			}
			if !open {
				otherOnScreen()
			}
		}
	}()
	// Started with no Osixia Atoll session claimed, as when the computer
	// starts into the ordinary session of the Linux: the VMs agent.env gives
	// would keep its USB, its Bluetooth, its network. Without a claim within
	// a minute, the computer gets them back (ARCHITECTURE.md 11.6.5); a
	// restart of osixia-atoll-agent during an Osixia Atoll session is claimed again
	// within seconds, nothing moves.
	if mode == holders.Session {
		go func() {
			select {
			case <-ctx.Done():
				return
			case <-time.After(sessionGrace):
			}
			if !holding.SessionOpen() {
				log.Print("holders: no Osixia Atoll session: the computer gets its functions back")
				holding.Reconcile(ctx)
				moveSession()
			}
		}()
	}
	trials := make(chan struct{}, 1)
	go expireTrials(ctx, holding, trials)
	call = withHolders(call, holding, checks, sessions, func() {
		moveSession()
		stateChanges.bump()
		select {
		case trials <- struct{}{}:
		default:
		}
	}, func(pid int32) {
		if mode == holders.Session {
			sessionEnd.left(ctx, pid)
		}
	})
	// How Osixia Atoll is installed, in every response, and on our ISO the
	// keyboard and the mouse of the computer.
	inputs := input.Open(*inputStore)
	call = withInput(call, inputs, mode == holders.ISO, input.SystemLayout, policies.ShownComputer)
	// The protections of the firmware, read once, in every response.
	call = withFirmware(call, firmware.Read(firmware.System))
	// The authenticated disk among them, a sector refused an anomaly.
	call = withDisk(call, disks)
	call = withDistribution(call, iso)
	// On our ISO, the lock of the modules not set: an anomaly of the bars.
	call = withModulesLock(call, iso)
	// In an added session, AppArmor off: an anomaly of the bars.
	call = withAppArmorOff(call, iso)
	// The journal that no longer writes: an anomaly of the bars.
	call = withJournalFailure(call, output.Failing)
	// Libvirt that no longer answers: an anomaly of the bars.
	libvirt := &sysvm.Frozen{Changed: stateChanges.bump}
	go libvirt.Follow(ctx)
	call = withLibvirtFrozen(call, libvirt.Now)
	// Files of the state taken back by a return: an anomaly of the bars.
	call = withStateReturned(call, returned, time.Now)
	// On our ISO, the TPM lock left provisional at this start.
	call = withProvisionalLock(call, mode == holders.ISO, provisionalMark)
	// The policies, read and changed, their revision in every response; that
	// of the person is the one of the session account.
	// The vault closed, or open again: the islets lose their
	// devices and network, or get their network back.
	managedUSB := managedUSBAccess{
		files: keysOfComputer,
		rules: deviceRuleStore, access: deviceAccess,
		computer: func() bool { return computerKeyFiles() != nil },
	}
	vaultChanged := func() {
		// First: closed, an exchange under way is cut at once.
		mdm.followSpace(func() bool { return spaceOpen() && !locked() })
		owner := person()
		if locked() {
			owner = ""
		}
		managed.revokeSessionStreams(owner)
		managedUSB.recheck(ctx, managed.snapshot(), owner)
		// Her space open or closed, its room counts or not.
		managed.room.wake()
		// The guest agents of the islets of the person open alone reach
		// the gateway, locked or not: paused, they get the time again
		// at their resumption.
		managed.guestChannels(person())

		// Open, the Bluetooth VM that waited starts, and the USB passes;
		// closed, it stops passing.
		recheckUSB()
		if bt := vms.Bluetooth(); bt != nil {
			bt.SetForbidden(!vms.bluetoothAllowed())
		}
		if locked() {
			if usb := vms.USB(); usb != nil {
				usb.DetachIslets()
			}
		}
		leaving.wake()
		stateChanges.bump()
		hostNetwork.Wake()
		hostBluetooth.Wake()
		if err := service.PolicyChanged(ctx); err != nil {
			log.Printf("network: the vault not applied at once: %v", err)
		}
	}
	policyChanged := func() {
		// The mode open ends once the MDM allows no administration here.
		if administrator.Closed() {
			administrator.Lock()
		}
		disks.refresh()
		deviceAccess.recheck(nil)
		battery.energy.policyChanged()
		recheckGuards(battery, startScreen.Load())
		updates.sourceChanged(updates.chosen(policies.ShownComputer()))
		portal.limitOpening()
		portal.networkChanged()
		if modules != nil {
			modules.apply()
		}
		if journal != nil {
			go journal.apply(ctx)
		}
		if retention != nil {
			go retention.apply(ctx)
		}
		if goBack != nil {
			go goBack.settle(ctx, false)
		}
		if portal.refused() {
			// Stop the page independently of the network policy update.
			go portal.closeIfRefused()
		}
		isolation(true)
		public.apply()
		recheckUSB()
		if locked() {
			if usb := vms.USB(); usb != nil {
				usb.DetachIslets()
			}
		}
		fileSending.recheck()
		clipboardSending.recheck()
		deviceRuleStore.recheck()
		deviceAccess.recheck(usbOfTheMoment{vms.USB})
		if usb := vms.USB(); usb != nil {
			usb.LendPolicyChanged()
		}
		if err := connectivity.apply(ctx, vms.rules()); err != nil {
			log.Printf("captive portal test of the computer: %v", err)
		}
		if n := vms.Network(); n != nil {
			if err := n.SetRules(ctx, vms.rules()); err != nil {
				log.Printf("network VM: the policy not applied at once: %v", err)
			}
		}
		hostNetwork.Wake()
		hostBluetooth.Wake()
		if bt := vms.Bluetooth(); bt != nil {
			bt.SetForbidden(!vms.bluetoothAllowed())
		}
		stateChanges.bump()
		if err := service.PolicyChanged(ctx); err != nil {
			log.Printf("network: the policy not applied at once: %v", err)
		}
		// The delays of the lock and the public place: what shortens
		// applies at once.
		station.placeChanged()
		// A computer just enrolled exchanges at once.
		mdm.moved()
	}
	computerConfigured.Store(&policyChanged)
	mdm.applied = policyChanged
	call = withPolicy(call, policies, person, vms.Network, service, administrator.Allowed, policyChanged)
	// Its export to a key and its import from one, through the USB VM.
	transfers := &policyTransfer{computerMark: service.ComputerMark, start: inputs.StartAccessibility(policies.Computer), usbNow: func() keyFiles {
		if side := keysSide(vms.USB(), computerKeyFiles); side != nil {
			return usbKeys{side}
		}
		return nil
	}, sealer: sealer, reload: func() {
		if space != nil {
			space.reloadCurrent()
		}
	}, store: policies, person: person, admin: administrator, people: people, iso: mode == holders.ISO, islets: islet, vaults: personVault, recovery: recoveryKey, pending: pending, admitted: admitted, journal: transferJournal,
		enrol: service.EnrolWith, changed: policyChanged, now: time.Now, readFolder: offlineEnrollment.Load().ReadFolder, folderAccepted: mdm.folderAccepted}
	call = withPolicyTransfer(call, transfers)
	additions.lock = &transfers.mu
	organizationTransfers.Store(transfers)
	deletions := &personDeletion{transfers: transfers, retained: retainedInputs}
	// The people of the organization file kept, on our ISO, before anything
	// of anyone is served (organization_file.go); their data waiting,
	// opened for them.
	if changed, err := applyKeptPeople(ctx, keptOrganizationDir(filepath.Dir(*state)), transfers, time.Now()); err != nil {
		log.Printf("people of the organization file: %v", err)
	} else if changed {
		log.Print("people of the organization file: on the computer")
	}
	if err := openKeptPeople(keptOrganizationDir(filepath.Dir(*state)), transfers); err != nil {
		log.Printf("people of the organization file: %v", err)
	}
	call = withSecureJournal(call, journal)
	// The exchanges with the MDM (ARCHITECTURE.md 7.3).
	mdm.Changed(stateChanges.bump)
	call = withMDMSync(call, mdm, func() bool { return !locked() })
	asking := newAssistance(public.name, stateChanges.bump)
	mdm.asking = asking
	call = withAssistance(call, asking, mdm, func() bool { return !locked() })
	// Erasing the computer, on our ISO alone (erase.go).
	erase := newComputerErase(mode == holders.ISO, administrator, personVault.Locked, battery.OnBattery, stateChanges.bump)
	call = withComputerErase(call, erase)
	// The administrator mode, outermost: no reserved function passes it
	// while it is closed.
	call = withAdmin(call, administrator)
	// Setting the code keeps its key of recovery with it.
	call = withRecoveryKey(call, recoveryKey)
	// The vault of the person (ARCHITECTURE.md 6.0.1), opened by their
	// secret, which no other layer sees.
	// The islets of the person open alone, whatever the interface names.
	call = withOwnIslets(call, trusted, person)
	// Locked or not, the network bounds and the devices follow at once.
	// Let in or not, the same.
	call = withAdmissions(call, admitted, administrator.Allowed, vaultChanged)
	// The settings of the person, read again from their space when it opens
	// or closes (ARCHITECTURE.md 2.1): the values of the computer before.
	// On our ISO, nothing of the person before her account is bound.
	space = newPersonalSpace(served.uid, func() string {
		if _, bound := binding.account.get(); !bound {
			return ""
		}
		return person()
	}, personVault.State)
	personVault.releaseSpace = space.release
	space.clearOwn = ownChoicesClearer(policies, sealer, pending.Exists)
	islet.privateSpace = space.referenceSpace
	personVault.stopImageCopies = islet.keeper.StopPerson
	islet.keeper.accept = func(owner string) bool {
		return owner != "" && owner == person() && !personVault.closing.Load() &&
			station.State().Phase == agentv1.StationLock_PHASE_UNSPECIFIED
	}
	space.reload = []func(personaldir.Files){
		func(_ personaldir.Files) { leaving.read.Store(false) },
		func(_ personaldir.Files) { updates.stop() },
		// The catalogs they trust, sealed, first: what follows verifies
		// by them.
		func(f personaldir.Files) {
			if _, closed := f.(personaldir.Closed); !closed {
				f = sealer.Seal(f, person())
			}
			catalogs.Reload(f)
		},
		// The tokens of the private catalogs their policy gives.
		givenCatalogTokens.Reload,
		islands.reload, fileSending.reload, clipboardSending.reload, deviceRuleStore.reload,
		func(f personaldir.Files) { deviceAccess.reload(f, usbOfTheMoment{vms.USB}) },
		station.reload, battery.energy.reload, asking.reload,
		func(f personaldir.Files) {
			pages.reload(f, sealer, person())
			if portal.refused() {
				go portal.closeIfRefused()
			}
		},
		// Their private networks, and the network settings of their islets,
		// over those of the computer (vpn/split.go).
		func(f personaldir.Files) {
			if err := service.Reload(context.Background(), f); err != nil {
				log.Printf("network: settings of the person: %v", err)
			}
		},
		// The Wi-Fi networks they joined, beside those of the policy.
		func(f personaldir.Files) {
			if n := vms.Network(); n != nil {
				if err := n.Reload(f); err != nil {
					log.Printf("network VM: Wi-Fi of the person: %v", err)
				}
			}
		},
		// Their paired devices but the keyboards and mice, at the computer.
		func(f personaldir.Files) {
			if bt := vms.Bluetooth(); bt != nil {
				bt.Reload(f)
			}
		},
		// Who holds each function: on our ISO, everything apart until a
		// vault opens, the choices of the administrator then.
		func(f personaldir.Files) {
			_, closed := f.(personaldir.Closed)
			holding.SetOpened(!closed)
			go holding.Reconcile(ctx)
		},
		// The docks they lend without question, sealed: lending is reserved.
		func(f personaldir.Files) {
			sealed := f
			if _, closed := f.(personaldir.Closed); !closed {
				sealed = sealer.Seal(f, person())
			}
			lendMemory.Load().Reload(sealed)
			if usb := vms.USB(); usb != nil {
				usb.LendPolicyChanged()
			}
		},
		// Then what follows from the space: the network open or closed.
		func(personaldir.Files) {
			policyChanged()
			vaultChanged()
		},
		leaving.reload,
	}
	vaultChangedLater.Store(&vaultChanged)
	go mdm.run(ctx)
	call = withEnergy(call, battery.energy)
	call = withVault(call, personVault, vaultChanged)
	call = withManagedIslets(call, managed, trusted, person, func() bool { return !locked() }, station, managedUSB,
		func() policy.Policy { return policies.Effective(person()) }, islet.authorizeReset)
	// A relaunch, the network and devices given once an islet answers,
	// go through the same checks as a request (managed_boot.go).
	managed.boots.Store(&isletBoots{replay: call, usbNow: vms.USB, station: station, changed: stateChanges.bump})
	unplugged := func(bus, identity string) { managed.usbForget("usb:"+bus, identity) }
	usbGone.Store(&unplugged)
	back := managed.usbBack
	usbReturned.Store(&back)
	// A device of the computer unplugged leaves its islet at once: QEMU would
	// take another one its address came to.
	replugged := func() {
		if had := managed.hostUSBChanged(); len(had) != 0 && !locked() {
			managedUSB.recheck(ctx, had, person())
		}
	}
	hostUSBEvent.Store(&replugged)
	call = withStorageRoom(call, managed.room, managed.switchBegun)
	call = withPortal(call, portal, func() bool { return !locked() })
	call = withStationLock(call, station, personVault)
	call = withVersionChangeRefusal(call, managed.switchUnfinished)
	// Nobody there, at the end of the lock and at a critical battery,
	// osixia-atoll-agent closes the islets and turns the computer off without the
	// interface (station_off.go).
	turnOff := &unattendedOff{suspended: personVault.suspendedNow, onNet: battery.setForcedAt,
		cut:      func(ctx context.Context) error { return managed.cutAll(ctx, station) },
		cutEvery: func(ctx context.Context) error { return managed.cutEvery(ctx, station) },
		times: func(ctx context.Context, most time.Duration) (map[string]time.Duration, time.Duration) {
			return managed.closeTimes(ctx, trusted, person(), policies.Effective(person()), most)
		},
		close: func(ctx context.Context, times map[string]time.Duration, deadline func(time.Duration) time.Time) {
			managed.closeUnattended(ctx, station, times, deadline)
		},
		powerOff: func() error { return powerOff(false) }, reboot: func() error { return powerOff(true) }, force: forceOff, stopping: systemStopping}
	if mode != holders.ISO {
		turnOff.installing = installingPackages
	}
	sessionOver := func() { turnOff.sessionEnded(ctx) }
	// In an added session, the islets still on when it ends close as
	// nobody is there, then the vault (session_vault.go).
	closeAtEnd := func(ctx context.Context) {
		times := managed.closeLimits(trusted, person(), policies.Effective(person()), 0)
		managed.closeUnattended(ctx, station, times, time.Now().Add)
	}
	sessionIsletsClose.Store(&closeAtEnd)
	personSessionEnded.Store(&sessionOver)
	turnOffToErase := func(restart bool) { turnOff.erase(ctx, restart) }
	erase.turnOff.Store(&turnOffToErase)
	erase.takeUp(ctx)
	// The battery (battery_guard.go): the warning and the emergency
	// shutdown, at the thresholds of the computer.
	battery.shutdown = func() { turnOff.battery(ctx) }
	go battery.Run(ctx)
	go managed.room.follow(ctx, managed, station)
	call = withBatteryGuard(call, battery)
	// The start screen left alone turns the computer off (start_off.go): on
	// our ISO only, an added session being on a Linux of its own; and only
	// while the sessions are followed, a session never seen otherwise.
	var guard *startScreenGuard
	if mode == holders.ISO && sessions != nil {
		guard = newStartScreenGuard(func() int { return policies.Computer().StartOff() }, sessions.Known, stateChanges.bump)
		guard.shutdown = func() { turnOff.startScreen(ctx) }
		guard.enrolling = func() bool { return people.New() && offlineEnrollment.Load().Enrolling() }
		startScreen.Store(guard)
	}
	call = withStartScreenGuard(call, guard)
	lockPreparation := newStationPreparation(ctx, station, person, islet.keeper.StopPerson, transfers.cancelForLock, space.SetPaused,
		func(ctx context.Context, revision uint64) error { return managed.confirmPause(ctx, station, revision) },
		&workHold{dir: vaultwork.Dir}, personVault.Suspend, personVault.ForgetChange)
	// The locked screen tells a vault left open while a work ends.
	station.followAside(lockPreparation.Prepared, stateChanges.bump)
	// The islets paused at the lock and resumed at its end, apart: the lock
	// and the unlock do not wait for libvirt (stationLock.transitions).
	followIslets := follow(ctx, func() {
		if err := managed.pause(ctx, station); err != nil {
			log.Printf("managed islets: pause after locking: %v", err)
		}
		if err := managed.resume(ctx, station, person()); err != nil {
			log.Printf("managed islets: resume after unlocking: %v", err)
		}
		managed.room.wake()
	})
	lockDone := func() {
		if station.phaseNow() != agentv1.StationLock_PHASE_UNSPECIFIED {
			hostBluetooth.Revoke()
			if bt := vms.Bluetooth(); bt != nil {
				if err := bt.Revoke(); err != nil {
					log.Printf("bluetooth: pending commands not cancelled at the lock: %v", err)
				}
			}
			managed.revokeSessionStreams("")
			portal.close("locked")
		}
		// A keyboard accepted to unlock only stops once unlocked.
		recheckUSB()

		stateChanges.bump()
		updates.deferDownload()
		if err := service.PolicyChanged(ctx); err != nil {
			log.Printf("network: the lock not applied at once: %v", err)
		}
		followIslets()
		leaving.wake()
		lockPreparation.notify()
		turnOff.follow(ctx, station.State())
	}
	lockChanged.Store(&lockDone)
	// A previous agent or a suspended vault can already have locked the
	// computer before the callbacks were ready.
	if station.phaseNow() != agentv1.StationLock_PHASE_UNSPECIFIED || personVault.keyCleared() {
		lockDone()
	} else {
		lockPreparation.notify()
	}
	call = withPersonalSpace(call, space)
	// And who it is, for the interface to find their space.
	call = withPerson(call, people, admitted, byAdminCode(administrator))
	// « Qui êtes-vous ? », and adding a person (persons.go).
	// A person chosen, or made for the account served in an added session:
	// her directory, and her vault and space read again.
	personChosen := func(id string) {
		prepare()
		personVault.Forget()
		space.follow(context.Background())
		vaultChanged()
	}
	call = withPersons(call, people, personsActions{
		iso: mode == holders.ISO, allowed: administrator.Allowed, admitted: admitted,
		remove: deletions.Remove,
		chosen: personChosen, byCode: byAdminCode(administrator),
	})
	// The watch, outermost: every response carries its revision, and the
	// interface waits for the next change rather than polling.
	// Retry retired identities once per start, without polling or delaying the UI.
	go func() {
		cleanup, cancel := context.WithTimeout(ctx, agentipc.SlowRequestTime)
		defer cancel()
		if err := deletions.Resume(cleanup); err != nil {
			log.Printf("person cleanup pending: %v", err)
		}
	}()
	if iso {
		call = updates.withProgress(call, spaceOpen, policies.ShownComputer)
	}
	inner := binding.serve(withVaultLock(withGuestUpdates(call, &guestUpdates{directory: guestUpdatesDirectory, files: fileSending, staged: map[string]*preparedGuestUpdate{}, owned: func(id string) bool { return trusted.Owned(id, person()) }}), locked, admitted.Required))
	// Only the session on the screen, of the account served: on our ISO,
	// none before it is bound; in an added session, its person made at its
	// first request (withAccountPerson).
	session := inner
	if !iso {
		session = withAccountPerson(session, people, personChosen)
	}
	server := agentipc.HandlerFor(binding.account.uid32, withWatch(withScreen(seat, binding.account.uid32, agentipc.PeerPID, session), stateChanges))
	// On our ISO, the account of the person, bound once she is known
	// (account_binding.go): everything that took the account at its
	// creation takes it now, before anything of hers is served.
	binding.lookup = func(id string) (servedAccount, error) { return accounts.lookup(people, id) }
	// What listens for an account, stopped when the person of the welcome
	// screen goes with an organization file (afterOrganizationFile).
	binding.unbind = func(servedAccount) {
		for _, stop := range stopDisplays {
			stop()
		}
		stopDisplays = nil
	}
	binding.bind = func(a servedAccount) error {
		if err := prepareFilesPorts(clipboard.Sockets, a.uid); err != nil {
			return err
		}
		if err := os.Chown(*socket, 0, a.gid); err != nil {
			return err
		}
		served = a
		pending.uid = a.uid
		driver.UID = a.uid32()
		vms.setUID(a.uid)
		if usb != nil {
			usb.SetSessionUID(a.uid)
		}
		if bluetoothVM != nil {
			bluetoothVM.SetSessionUID(a.uid)
		}
		islet.session, islet.updates.session = a.uid, a.uid
		fileSending.session, clipboardSending.uid = a.uid, a.uid
		portal.sessionUID = a.uid32()
		space.bindAccount(a.uid)
		sessions.SetUID(a.uid32())
		managed.validate(ctx, a.uid, trusted)
		listenDisplays(a)
		return nil
	}
	// The start window, on our ISO (ARCHITECTURE.md 6.0.1, 6.2): by its own
	// socket, the actions of the start alone, while it is on the screen.
	// Then the session of the person, once her space is open, she let in,
	// and her first start over (session_handover.go).
	handover := &sessionHandover{seat: seat, person: person, account: binding.account.get,
		ready:    func() bool { return spaceOpen() && !locked() },
		welcomed: func() bool { return people.Start().GetWelcomed() },
		fresh:    func(ctx context.Context, id string, uid int) error { return ensureFreshHome(ctx, callVault, id, uid) },
		start:    logind.StartUnit, stop: logind.StopUnit, wait: time.Second}
	var startServer *http.Server
	var startListener net.Listener
	if iso {
		background := func() string { print, _ := policy.FilePrint(policies.Organization().Background); return print }
		startServer, startListener = serveStart(seat, withStartActions(handover.after(ctx, binding.afterOrganizationFile(binding.choose(inner), people.Current, deletions.Resume, personChosen)), handover.started.Load, background))
		// A session of a person already open, at a start again of the
		// agent: hers.
		if err := handover.resume(ctx, people, func(id string) error {
			if people.Current() == "" {
				return people.Choose(id)
			}
			return nil
		}); err != nil {
			log.Printf("session of a person already open: %v", err)
			firstAgent = false
		}
		if id := person(); id != "" {
			if a, err := binding.lookup(id); err != nil {
				log.Printf("account of the person of this start: %v", err)
			} else if err := binding.bindTo(a); err != nil {
				log.Printf("account of the person of this start: %v", err)
			} else {
				prepare()
			}
		}
	}
	// One exception of the first keyboard for both sides of the USB: the
	// USB VM and, on our ISO, the sockets the computer keeps.
	var firstSpent atomic.Bool
	firstKeyboard := func() bool {
		return !firstSpent.Swap(true) && !handover.started.Load() && space.beforeFirstOpening() &&
			station.phaseNow() == agentv1.StationLock_PHASE_UNSPECIFIED && !lid.Keyboard()
	}
	// Until the first opening, the lid open leaves it for when it closes.
	ownKeyboard := func() bool { return space.beforeFirstOpening() && lid.Keyboard() }
	if usb != nil && firstAgent {
		usb.FirstKeyboard, usb.OwnKeyboard = firstKeyboard, ownKeyboard
	}
	// On our ISO, the keyboards and mice of the sockets the computer keeps
	// follow the admission of those of the USB VM (ARCHITECTURE.md 11.6.1,
	// « Quels contrôleurs »).
	if iso {
		kept := keptUSB(vms.USB, vms.Bluetooth)
		if firstAgent {
			kept.FirstKeyboard, kept.OwnKeyboard = firstKeyboard, ownKeyboard
			vms.firstKeyboard, vms.ownKeyboard = firstKeyboard, ownKeyboard
		}
		keptInputs.Store(kept)
		go kept.RunKept(ctx, func(stream *os.File) { vminput.ServeExclusive(stream, usbvm.KeptDevice) })
	}
	// The state of the vault, read once now: a vault left open by an
	// earlier osixia-atoll-agent serves its islets again without waiting for the
	// interface.
	go func() {
		if personVault.State(ctx); !locked() {
			vaultChanged()
		}
		space.follow(ctx)
		if iso {
			handover.maybe(ctx)
		}
	}()
	if networkVM != nil {
		vms.network = start(ctx, netLoop{networkVM})
	}
	if firewallVM != nil {
		vms.fw = firewallVM
		if !driver.Asleep {
			vms.firewall = start(ctx, firewallVM)
		}
	}
	if tunnelVM != nil {
		vms.tunnel = start(ctx, tunnelVM)
	}
	vms.publish()
	if bluetoothVM != nil {
		vms.bt = start(ctx, bluetoothVM)
	}
	if usb != nil {
		vms.usb = start(ctx, usb)
	}
	vms.publish()
	// On our ISO, the VMs take their functions from the start, before any
	// space opens (ARCHITECTURE.md 11.6.5): once the first check told what
	// they can hold, and the firewall VM, which the network VM needs, runs.
	if mode == holders.ISO {
		go func() {
			select {
			case <-ctx.Done():
			case <-checks.ready:
				holding.Reconcile(ctx)
			}
		}()
	}
	go vms.followClock(ctx)
	networkDone := make(chan error, 1)
	go func() {
		err := service.Run(ctx)
		networkDone <- err
		if err != nil {
			log.Print("network service stopped: ", err)
			cancel()
		}
	}()
	go func() {
		<-ctx.Done()
		stop, c := context.WithTimeout(context.Background(), 3*time.Second)
		defer c()
		_ = server.Shutdown(stop)
		if startServer != nil {
			_ = startServer.Shutdown(stop)
		}
	}()
	if startServer != nil {
		go func() {
			if err := startServer.Serve(startListener); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Print("start window socket: ", err)
			}
		}()
	}
	if iso {
		go islet.updates.followTrial(ctx)
		// The unit waits for this agent to serve: never wait for it here.
		go goBack.settle(ctx, true)
	}
	serveErr := notifyReady(iso, startListener)
	if serveErr == nil {
		if iso {
			log.Print("Osixia Atoll agent ready for the start window")
		} else {
			log.Print("Osixia Atoll agent ready for the account ", strconv.Itoa(served.uid))
		}
		serveErr = server.Serve(l)
	}
	cancel()
	err = <-networkDone
	vms.wait()
	if blockErr := service.Shutdown(); blockErr != nil {
		log.Print("could not close network gate: ", blockErr)
	}
	if shutdown != nil {
		_ = shutdown.Release()
	}
	if announced.Load() || systemStopping() {
		closeVaultAtShutdown(stopped, personVault, turnOff.reason(), func(ctx context.Context) error { return managed.cutEvery(ctx, station) })
	}
	if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
		log.Fatal(serveErr)
	}
	if err != nil {
		// A failed network worker must trigger systemd's Restart=on-failure.
		log.Fatal(err)
	}
}

// usbVM describes the USB system VM of the image in dir (ARCHITECTURE.md
// 11.6.1), or nil without image; in development, devices lists the host USB
// devices it receives. controllers are the USB controllers it drives whole. The devices it gives to the environments go
// through sockets of the session account uid.
func usbVM(dir, devices, controllers string, uid int) *usbvm.Manager {
	m, err := newUSBVM(dir, devices, controllers, uid)
	if err != nil {
		log.Fatal(err)
	}
	return m
}

// newUSBVM is usbVM, its errors returned, for a VM described while
// osixia-atoll-agent runs (ARCHITECTURE.md 11.6.5).
// isletsLocked tells the USB VMs whether the islets are to get no device
// (vaults.Locked); set by main before any is made.
var isletsLocked = func() bool { return false }

func newUSBVM(dir, devices, controllers string, uid int) (*usbvm.Manager, error) {
	if dir == "" {
		return nil, nil
	}
	list, err := usbvm.ParseDevices(devices)
	if err != nil {
		return nil, err
	}
	list = usbvm.WithoutAdapters(list)
	pci, err := usbvm.ParseControllers(controllers)
	if err != nil {
		return nil, err
	}
	// Nothing to hold, no VM: the computer keeps its USB, until the page
	// Protection gives it controllers (ARCHITECTURE.md 11.6.5).
	if len(pci) == 0 && len(list) == 0 {
		return nil, nil
	}
	for _, f := range []string{"vmlinuz", "initramfs.cpio", sysvm.Manifest} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			log.Printf("usbvm: no image in %s, no USB VM: %v", dir, err)
			return nil, nil
		}
	}
	return withLending(&usbvm.Manager{Changed: stateChanges.bump, Prepare: prepareSystemVMIdentity, IsletsLocked: isletsLocked,
		Used: func(identity, name string, keyboard bool) { usbUsed(identity, name, keyboard) },
		Gone: func(bus, identity string) {
			if gone := usbGone.Load(); gone != nil {
				(*gone)(bus, identity)
			}
		},
		Listed: func() {
			if listed := usbListed.Load(); listed != nil {
				(*listed)()
			}
		},
		UPS: func(ups *usbvmv1.Ups) {
			if told := usbUPS.Load(); told != nil {
				(*told)(ups)
			}
		},
		Back: func() {
			if back := usbReturned.Load(); back != nil {
				(*back)()
			}
		},
		Passes:     func() usbvm.Passing { return usbPasses() },
		BootAdmits: func(identity string) bool { return usbBootAdmit(identity) },
		LockAdmits: func(identity string) bool { return usbLockAdmit(identity) },
		// A keyboard retained at the start on a socket the computer keeps
		// takes the exception of the first keyboard away, as one of the VM.
		OtherKeyboard: func() bool { return keptInputs.Load().RetainedAtStart() },
		Config: usbvm.Config{
			Sockets:      agentipc.USBSockets,
			AudioSockets: agentipc.AudioSockets,
			UID:          uid,
			Name:         "osixia-atoll-usb",
			Kernel:       filepath.Join(dir, "vmlinuz"),
			Initramfs:    filepath.Join(dir, "initramfs.cpio"),
			Console:      "/var/log/libvirt/qemu/osixia-atoll-usb-console.log",
			MemoryMiB:    sysvm.USBMemoryMiB,
			Devices:      list,
			Controllers:  pci,
		}}), nil
}

// btVM describes the Bluetooth system VM of the image in dir
// (ARCHITECTURE.md 11.6.4), or nil without image: the host then keeps BlueZ.
func btVM(dir, store string, uid int) *btvm.Manager {
	// Not installed (scripts/build-btvm.sh, osixia-atoll-vm-bt): the host keeps
	// BlueZ.
	if _, err := os.Stat(dir); dir == "" || os.IsNotExist(err) {
		return nil
	}
	for _, f := range []string{"vmlinuz", "initramfs.cpio", sysvm.Manifest} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			log.Printf("btvm: no image in %s, no Bluetooth VM: %v", dir, err)
			return nil
		}
	}
	return &btvm.Manager{Changed: stateChanges.bump, Prepare: prepareSystemVMIdentity, Store: btvm.Store{Path: store},
		Used: func(address, name string, keyboard bool) { btUsed(address, name, keyboard) },
		Config: btvm.Config{
			Name:         "osixia-atoll-bluetooth",
			Kernel:       filepath.Join(dir, "vmlinuz"),
			Initramfs:    filepath.Join(dir, "initramfs.cpio"),
			Console:      "/var/log/libvirt/qemu/osixia-atoll-bluetooth-console.log",
			MemoryMiB:    sysvm.MemoryMiB,
			AudioSockets: agentipc.AudioSockets,
			UID:          uid,
		}}
}

// vpnVM describes the VPN system VM of the image in dir (ARCHITECTURE.md
// 11.6.3), or nil without image: the host then carries the tunnels.
func vpnVM(dir string) *vpnvm.Manager {
	if dir == "" {
		return nil
	}
	for _, f := range []string{"vmlinuz", "initramfs.cpio", sysvm.Manifest} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			log.Printf("vpnvm: no image in %s, the host carries the tunnels: %v", dir, err)
			return nil
		}
	}
	return &vpnvm.Manager{Prepare: prepareSystemVMIdentity, Config: vpnvm.Config{
		Name:      "osixia-atoll-vpn",
		Kernel:    filepath.Join(dir, "vmlinuz"),
		Initramfs: filepath.Join(dir, "initramfs.cpio"),
		Console:   "/var/log/libvirt/qemu/osixia-atoll-vpn-console.log",
		MemoryMiB: sysvm.MemoryMiB,
	}}
}

// fwVM describes the firewall system VM of the image in dir for
// environments environments (ARCHITECTURE.md 11.6.3), or nil without
// image: the host then filters the environments.
func fwVM(dir string, environments []int) *fwvm.Manager {
	if dir == "" {
		return nil
	}
	for _, f := range []string{"vmlinuz", "initramfs.cpio", sysvm.Manifest} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			log.Printf("fwvm: no image in %s, the host filters the environments: %v", dir, err)
			return nil
		}
	}
	return &fwvm.Manager{Prepare: prepareSystemVMIdentity, Config: fwvm.Config{
		Name:         "osixia-atoll-firewall",
		Kernel:       filepath.Join(dir, "vmlinuz"),
		Initramfs:    filepath.Join(dir, "initramfs.cpio"),
		Console:      "/var/log/libvirt/qemu/osixia-atoll-firewall-console.log",
		MemoryMiB:    sysvm.MemoryMiB,
		Environments: environments,
	}}
}

// netVM describes the network system VM of the image in dir for the cards
// of the host at the PCI addresses cards (ARCHITECTURE.md 11.6.3), its
// connections kept in store, or nil without image or cards: the host then
// keeps its cards. relay are the cards of the host relayed to it, their
// IOMMU group not given whole. rules are those of the policy (networkRules).
func netVM(dir, cards, relay, store string, rules netvm.Rules) *netvm.Manager {
	m, err := newNetVM(dir, cards, relay, store, rules)
	if err != nil {
		log.Fatal(err)
	}
	return m
}

// newNetVM is netVM, its errors returned: a VM described while osixia-atoll-agent
// runs must not stop it (ARCHITECTURE.md 11.6.5).
func newNetVM(dir, cards, relay, store string, rules netvm.Rules) (*netvm.Manager, error) {
	if dir == "" || cards == "" && relay == "" {
		return nil, nil
	}
	pci, err := sysvm.ParsePCI(cards, "network card")
	if err != nil {
		return nil, err
	}
	relayPCI, err := sysvm.ParsePCI(relay, "relayed network card")
	if err != nil {
		return nil, err
	}
	var relayed []netvm.Relay
	for _, p := range relayPCI {
		if slices.Contains(pci, p) {
			return nil, fmt.Errorf("network card %s: given whole and relayed", p)
		}
		r, err := netvm.RelayOf("/sys", p)
		if err != nil {
			return nil, err
		}
		relayed = append(relayed, r)
	}
	for _, f := range []string{"vmlinuz", "initramfs.cpio", sysvm.Manifest} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			log.Printf("netvm: no image in %s, the host keeps its cards: %v", dir, err)
			return nil, nil
		}
	}
	m := &netvm.Manager{Changed: stateChanges.bump, Prepare: prepareSystemVMIdentity, Config: netvm.Config{
		Name:      "osixia-atoll-network",
		Kernel:    filepath.Join(dir, "vmlinuz"),
		Initramfs: filepath.Join(dir, "initramfs.cpio"),
		Console:   "/var/log/libvirt/qemu/osixia-atoll-network-console.log",
		MemoryMiB: sysvm.NetworkMemoryMiB,
		Cards:     pci,
		Store:     store,
		Relayed:   relayed,
		Rules:     rules,
	}}
	if networkCertificate != nil {
		m.Client = networkCertificate
	}
	return m, nil
}
