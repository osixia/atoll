// Command osixia-atoll-system assembles the immutable system of Osixia
// Atoll's ISO (ARCHITECTURE.md 13.3): Debian forky and Atoll's packages,
// committed into OSTree and signed with the system key, its delta from the
// previous version, and the two UKIs that boot it from a stable slot. The
// CI only calls it; an organization uses it to assemble its own system
// with its key. It never runs on the computers it builds for.
//
//	osixia-atoll-system keygen -out DIR [-owner NAME] [-pcr]
//	osixia-atoll-system build -work DIR -key FILE [-secureboot DIR] -version V [-station DIR | -deb FILE...]
//	osixia-atoll-system test -work DIR -program FILE
//	osixia-atoll-system release -work DIR -version V -station DIR -key FILE -out DIR
//	osixia-atoll-system disk -work DIR -version V -out FILE
//
// The work directory must be reachable by the root of a user namespace
// (outside a private home directory, for example under /var/tmp) when the
// command does not run as root.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"github.com/osixia/atoll/contracts/buildinfo"
	"github.com/osixia/atoll/system-builder/internal/system"
)

func main() {
	log.SetFlags(0)
	log.SetPrefix("osixia-atoll-system: ")
	if system.IsPostCopyInit() {
		os.Exit(system.PostCopyInit())
	}
	if len(os.Args) == 2 && os.Args[1] == system.GuestCommand {
		os.Exit(system.GuestMain())
	}
	if len(os.Args) > 1 && os.Args[1] == system.ChrootHelper {
		os.Exit(system.ChrootMain(os.Args[2:]))
	}
	if len(os.Args) < 2 {
		usage()
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var err error
	switch os.Args[1] {
	case "keygen":
		err = keygen(os.Args[2:])
	case "trust":
		err = trustBundle(os.Args[2:])
	case "build":
		err = build(ctx, os.Args[2:])
	case "test":
		err = test(ctx, os.Args[2:])
	case "release":
		err = releaseCommand(ctx, os.Args[2:])
	case "disk":
		err = disk(ctx, os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		log.Fatal(err)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage:
  osixia-atoll-system keygen -out DIR [-owner NAME] [-pcr]
  osixia-atoll-system trust -in DIR -out FILE
  osixia-atoll-system build -work DIR -key FILE [-secureboot DIR] -version V [-station DIR | -deb FILE...] [-package NAME]... [-update-url URL -update-trust FILE] [-revoked-ukis FILE] [-mirror URL] [-keyring FILE] [-kernel-args ARGS] [-refresh] [-iso] [-vm]
  osixia-atoll-system test -work DIR -program FILE [-mirror URL]
  osixia-atoll-system release -work DIR -version V -station DIR -key FILE -out DIR
  osixia-atoll-system disk -work DIR -version V -out FILE [-size 6G]`)
	os.Exit(2)
}

// releaseVersion is the version of a build with RELEASE=1 (scripts/version.sh).
var releaseVersion = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)

type list []string

func (l *list) String() string     { return strings.Join(*l, ",") }
func (l *list) Set(v string) error { *l = append(*l, v); return nil }

func keygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	out := fs.String("out", "", "directory for system.key (secret), system.pub and the Secure Boot keys in "+system.SecureBootDir)
	owner := fs.String("owner", system.TrialOwner, "name in the Secure Boot certificates")
	pcr := fs.Bool("pcr", false, "only the key of the PCR 11 policy, in "+system.SecureBootDir+", to a directory made before it")
	fs.Parse(args)
	if *out == "" {
		usage()
	}
	if *pcr {
		return system.NewPCRPolicyKey(filepath.Join(*out, system.SecureBootDir))
	}
	secret, public, err := system.NewKey()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(*out, 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(*out, "system.key"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintln(f, secret); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(*out, "system.pub"), []byte(public+"\n"), 0o644); err != nil {
		return err
	}
	if err := system.NewSecureBootKeys(filepath.Join(*out, system.SecureBootDir), *owner); err != nil {
		return err
	}
	return system.NewPCRPolicyKey(filepath.Join(*out, system.SecureBootDir))
}

func workdir(dir string) (system.Work, *system.Runner, error) {
	if dir == "" {
		return system.Work{}, nil, errors.New("-work is required")
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return system.Work{}, nil, err
	}
	if err := os.MkdirAll(abs, 0o755); err != nil {
		return system.Work{}, nil, err
	}
	r, err := system.NewRunner(abs, os.Stderr)
	return system.Work{Dir: abs}, r, err
}

func build(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("build", flag.ExitOnError)
	var o system.BuildOptions
	var debs, packages list
	work := fs.String("work", "", "work directory")
	fs.StringVar(&o.Key, "key", "", "system key (keygen)")
	fs.StringVar(&o.SecureBoot, "secureboot", "", "Secure Boot keys PK, KEK and db (keygen; default: "+system.SecureBootDir+" beside -key)")
	fs.StringVar(&o.Version, "version", "", "version of the system")
	station := fs.String("station", "", "directory of Debian packages for osixia-atoll-station and its dependencies")
	fs.Var(&debs, "deb", "Atoll package to install (repeatable)")
	fs.Var(&packages, "package", "Debian package to add (repeatable)")
	fs.StringVar(&o.Mirror, "mirror", system.DefaultMirror, "Debian mirror")
	fs.StringVar(&o.Keyring, "keyring", "", "Debian's archive keyring, to start the build tree on a computer whose keyring is not recent enough")
	trust := fs.String("update-trust", "", "signed TUF publication bundle")
	revoked := fs.String("revoked-ukis", "", "UKIs the dbx of this version revokes, every one so far: one SHA-256 of a signed UKI (Authenticode) in hexadecimal per line; none: no dbx in the version")
	fs.StringVar(&o.UpdateURL, "update-url", "", "HTTPS publication root for system updates")
	fs.StringVar(&o.KernelArgs, "kernel-args", "", "added to the UKIs' command line, for tests (-development only)")
	fs.BoolVar(&o.Development, "development", false, "a development version, never published: keeps the consoles and takes -kernel-args")
	fs.BoolVar(&o.Refresh, "refresh", false, "rebuild the build tree and ostree")
	fs.BoolVar(&o.ISO, "iso", false, "also make the version's ISO")
	var v system.VMOptions
	vm := fs.Bool("vm", false, "build as root in a forky virtual machine (the CI: /dev/kvm, no privileged container)")
	fs.StringVar(&v.Image, "vm-image", system.DefaultVMImage, "Debian cloud image of the virtual machine")
	fs.StringVar(&v.ImageSHA512, "vm-image-sha512", system.DefaultVMImageSHA512, "its SHA-512 fingerprint")
	fs.StringVar(&v.Memory, "vm-memory", "6G", "memory of the virtual machine")
	fs.Parse(args)
	if o.Key == "" || o.Version == "" {
		usage()
	}
	if *trust != "" {
		data, err := readTrustFile(*trust)
		if err != nil {
			return err
		}
		if len(data) == 0 {
			return errors.New("empty publication trust")
		}
		o.UpdateTrust = data
	}
	if *revoked != "" {
		b, err := os.ReadFile(*revoked)
		if err != nil {
			return err
		}
		if o.RevokedUKIs, err = system.ParseRevokedUKIs(b); err != nil {
			return fmt.Errorf("%s: %w", *revoked, err)
		}
	}
	if *station != "" {
		if len(debs) != 0 {
			return errors.New("-station and -deb cannot be combined")
		}
		files, err := stationPackages(ctx, *station)
		if err != nil {
			return err
		}
		debs = files
	}
	o.Debs, o.Packages = debs, packages
	if o.SecureBoot == "" {
		o.SecureBoot = filepath.Join(filepath.Dir(o.Key), system.SecureBootDir)
	}
	if releaseVersion.MatchString(buildinfo.Version()) && !o.Development {
		if err := system.RefuseTrialKeys(o.SecureBoot); err != nil {
			return err
		}
	}
	if *vm {
		if *work == "" {
			return errors.New("-work is required")
		}
		if err := system.BuildInVM(ctx, os.Stderr, *work, o, v); err != nil {
			return err
		}
		fmt.Printf("OSTree repository: %s\nUKIs: %s\n", filepath.Join(*work, "out/repo"), filepath.Join(*work, "out/uki"))
		if o.ISO {
			fmt.Printf("ISO: %s\n", filepath.Join(*work, "out/iso", system.ISOName(o.Version)))
		}
		return nil
	}
	w, r, err := workdir(*work)
	if err != nil {
		return err
	}
	if err := system.Build(ctx, r, w, o); err != nil {
		return err
	}
	fmt.Printf("OSTree repository: %s\nUKIs: %s\n", w.Host(system.InRepo), w.Host(system.InOut))
	if o.ISO {
		fmt.Printf("ISO: %s\n", w.Host(filepath.Join(system.InISO, system.ISOName(o.Version))))
	}
	return nil
}

func disk(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("disk", flag.ExitOnError)
	var o system.DiskOptions
	work := fs.String("work", "", "work directory")
	fs.StringVar(&o.Version, "version", "", "version built")
	fs.StringVar(&o.Output, "out", "", "raw disk image to write")
	fs.StringVar(&o.Size, "size", "6G", "size of the system partition")
	fs.Parse(args)
	if o.Version == "" || o.Output == "" {
		usage()
	}
	w, r, err := workdir(*work)
	if err != nil {
		return err
	}
	if err := system.Disk(ctx, r, w, o); err != nil {
		return err
	}
	fmt.Println("Disk:", o.Output)
	return nil
}
