// Command osixia-atoll-system assembles the immutable system of Osixia
// Atoll's ISO (ARCHITECTURE.md 13.3): Debian forky and Atoll's packages,
// committed into OSTree and signed with the system key, its delta from the
// previous version, and the two UKIs that boot it from a stable slot. The
// CI only calls it; an organization uses it to assemble its own system
// with its key. It never runs on the computers it builds for.
//
//	osixia-atoll-system keygen -out DIR [-owner NAME] [-pcr | -db]
//	osixia-atoll-system enroll -secureboot DIR [-keys DIR] [-db FILE,...] [-revoked-ukis FILE]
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
	"time"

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
	case "enroll":
		err = enroll(os.Args[2:])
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
  osixia-atoll-system keygen -out DIR [-owner NAME] [-pcr | -db]
  osixia-atoll-system enroll -secureboot DIR [-keys DIR] [-db FILE,...] [-revoked-ukis FILE]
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
	db := fs.Bool("db", false, "only a new db key, in "+system.SecureBootDir+", to take the place of another (enroll -db)")
	fs.Parse(args)
	if *out == "" || *pcr && *db {
		usage()
	}
	if *db {
		return system.NewSecureBootKey(filepath.Join(*out, system.SecureBootDir), "db", *owner)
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
	dir := filepath.Join(*out, system.SecureBootDir)
	if err := system.NewSecureBootKeys(dir, *owner); err != nil {
		return err
	}
	if _, err := system.Enroll(system.EnrollOptions{Dir: dir, Keys: dir, At: time.Now()}); err != nil {
		return err
	}
	return system.NewPCRPolicyKey(dir)
}

// enroll signs, with the private keys of PK and KEK, the writes the build
// takes: run offline, alone to read them (ARCHITECTURE.md 6.0.1).
func enroll(args []string) error {
	fs := flag.NewFlagSet("enroll", flag.ExitOnError)
	var o system.EnrollOptions
	fs.StringVar(&o.Dir, "secureboot", "", "directory given to build -secureboot, where the signed writes go")
	fs.StringVar(&o.Keys, "keys", "", "directory of PK.key and KEK.key with their certificates, kept offline (default: that of -secureboot, for tests)")
	db := fs.String("db", "", "certificates db is to hold, separated by commas (default: those it holds, or db.crt of -secureboot)")
	revoked := fs.String("revoked-ukis", "", "UKIs dbx is to revoke, every one so far (default: those it revokes)")
	fs.Parse(args)
	if o.Dir == "" || fs.NArg() != 0 {
		usage()
	}
	if o.Keys == "" {
		o.Keys = o.Dir
	}
	if *db != "" {
		o.DB = strings.Split(*db, ",")
	}
	var err error
	if o.Revoked, err = revokedUKIs(*revoked); err != nil {
		return err
	}
	o.At = time.Now()
	written, err := system.Enroll(o)
	if err != nil {
		return err
	}
	if len(written) == 0 {
		fmt.Println("Nothing to sign: the writes are already those asked.")
	}
	for _, name := range written {
		fmt.Println("Signed:", filepath.Join(o.Dir, name))
	}
	return nil
}

// revokedUKIs reads the list of the UKIs revoked; none without a file.
func revokedUKIs(path string) ([]string, error) {
	if path == "" {
		return nil, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	revoked, err := system.ParseRevokedUKIs(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return revoked, nil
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
	fs.StringVar(&o.SecureBoot, "secureboot", "", "directory of the db key, the certificates of PK and KEK and the writes they signed (keygen, enroll; default: "+system.SecureBootDir+" beside -key)")
	fs.StringVar(&o.Version, "version", "", "version of the system")
	station := fs.String("station", "", "directory of Debian packages for osixia-atoll-station and its dependencies")
	fs.Var(&debs, "deb", "Atoll package to install (repeatable)")
	fs.Var(&packages, "package", "Debian package to add (repeatable)")
	fs.StringVar(&o.Mirror, "mirror", system.DefaultMirror, "Debian mirror")
	fs.StringVar(&o.Keyring, "keyring", "", "Debian's archive keyring, to start the build tree on a computer whose keyring is not recent enough")
	trust := fs.String("update-trust", "", "signed TUF publication bundle")
	revoked := fs.String("revoked-ukis", "", "UKIs the dbx of this version revokes, every one so far, as signed by enroll: one SHA-256 of a signed UKI (Authenticode) in hexadecimal per line; none: no dbx in the version")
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
	var err error
	if o.RevokedUKIs, err = revokedUKIs(*revoked); err != nil {
		return err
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
		if err := system.RefuseOfflineKeys(o.SecureBoot); err != nil {
			return err
		}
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
