package builder

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha512"
	_ "embed"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	gohash "hash"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"text/template"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/osixia/atoll/contracts/catalog"
	"github.com/osixia/atoll/contracts/isletfile"
)

// A build makes an islet from its recipe, with nobody at its screen
// (ARCHITECTURE.md 12.9): a folder with islet.json, setup.sh, run as root
// in the VM, and files/, which setup.sh finds in $OSIXIA_ATOLL_BUILD_FILES;
// common/, next to the recipes, in $OSIXIA_ATOLL_BUILD_COMMON, what the
// recipes of a project share (copied as files/, within the same bound). A
// base starts from the cloud image of its system, checked against the
// print the recipe gives, which cloud-init configures once; an islet over a
// base starts from that base, built before. Three starts, headless:
//
//   - build: the recipe, the Osixia Atoll service, cloud-init removed;
//   - check: the session opens and the service answers, or no file is made;
//   - finish: what each islet must not share goes, the disk is trimmed.
//
// Then the islet is exported, signed when a key is given.
//
// Windows has no cloud image (ARCHITECTURE.md 12.9): its recipe has
// setup.ps1, and starts from the evaluation disc of Windows and that of
// virtio-win, each with its print. The build start installs it unattended
// (autounattend.xml on the seed) and runs osixia-atoll-build.ps1 at its
// first logon; the check starts it as Atoll will, TPM and Secure Boot
// included; the finish generalizes it (sysprep), a second answer file
// making the account of the person at the first start of each islet. Its
// build and finish starts have neither TPM nor Secure Boot: the islet keeps
// no firmware nor TPM, and gets its own when added.

//go:embed guest/osixia-atoll-build.sh
var buildScript []byte

//go:embed guest/osixia-atoll-build.ps1
var windowsBuildScript []byte

//go:embed guest/autounattend.xml
var autounattend string

//go:embed guest/osixia-atoll-oobe.xml
var windowsOOBE []byte

const (
	// RecipeFile names the description of a recipe in its folder.
	RecipeFile = "islet.json"
	setupFile  = "setup.sh"
	// windowsSetupFile is the setup of a Windows recipe, run by PowerShell.
	windowsSetupFile = "setup.ps1"
	filesDir         = "files"
	// commonDir, next to the folders of the recipes, holds what they share.
	commonDir = "common"

	seedLabel     = "cidata"
	buildFwCfg    = "opt/net.osixia.atoll.build"
	consoleSocket = "console.sock"
	imagesDir     = "images"

	buildOK     = "ATOLL-BUILD-OK"
	buildFailed = "ATOLL-BUILD-FAILED"

	// buildWithin bounds the start that runs the recipe; checkWithin the
	// one where the service must answer; finishWithin the last one.
	buildWithin  = 2 * time.Hour
	checkWithin  = 15 * time.Minute
	finishWithin = 10 * time.Minute
	// maxSeed bounds the files of a recipe and those it shares.
	maxSeed = 1 << 30
)

var validBuildMode = regexp.MustCompile(`^(build|finish)$`)

// Recipe describes an islet to build: what Atoll shows of it, where it
// starts from (Source, the cloud image of a system, or From, another
// islet), the tags it puts on its versions, its resources.
type Recipe struct {
	Storage     string `json:"storage,omitempty"`
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	System      string `json:"system"`
	// Source is the cloud image a recipe starts from, or the installation
	// disc of Windows; From, instead, the islet it starts from, as a FROM
	// of Docker: id:tag, or id alone for its latest (ARCHITECTURE.md 12.9).
	Source *Source `json:"source,omitempty"`
	From   string  `json:"from,omitempty"`
	// Drivers is the disc of virtio-win of a Windows recipe, whose Source
	// is the installation disc of Windows.
	Drivers *Source `json:"drivers,omitempty"`
	// Tags are put on each version it publishes, as debian:13.
	Tags      []string `json:"tags,omitempty"`
	DiskGiB   int      `json:"diskGiB,omitempty"`
	MemoryMiB int      `json:"memoryMiB,omitempty"`
	CPUs      int      `json:"cpus,omitempty"`
	Screens   int      `json:"screens,omitempty"`
	// Ephemeral: the islet starts afresh at each opening, without backups.
	Ephemeral bool `json:"ephemeral,omitempty"`
}

// Source is a cloud image, or a disc for Windows, and its print, SHA-512 or
// SHA-256, as its system publishes it: the commit of the recipe chooses it,
// never the build.
type Source struct {
	URL    string `json:"url"`
	SHA512 string `json:"sha512,omitempty"`
	SHA256 string `json:"sha256,omitempty"`
}

var (
	recipeID   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	recipeFrom = regexp.MustCompile(`^([a-z0-9][a-z0-9-]{0,63})(?::([0-9a-z][0-9a-z.+-]{0,31}))?$`)
	hex128     = regexp.MustCompile(`^[0-9a-f]{128}$`)
	hex64      = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// ReadRecipe reads the recipe of dir, strictly.
func ReadRecipe(dir string) (Recipe, error) {
	b, err := os.ReadFile(filepath.Join(dir, RecipeFile))
	if err != nil {
		return Recipe{}, err
	}
	decoder := json.NewDecoder(bytes.NewReader(b))
	decoder.DisallowUnknownFields()
	var r Recipe
	if err := decoder.Decode(&r); err != nil || decoder.More() {
		return Recipe{}, fmt.Errorf("%s : %w", RecipeFile, errors.Join(err, errors.New("illisible")))
	}
	if err := r.validate(); err != nil {
		return Recipe{}, fmt.Errorf("%s : %w", RecipeFile, err)
	}
	if info, err := os.Stat(filepath.Join(dir, r.setupFile())); err != nil || !info.Mode().IsRegular() {
		return Recipe{}, fmt.Errorf("La recette n’a pas de %s.", r.setupFile())
	}
	return r, nil
}

// fromID and fromTag are the islet the recipe starts from and its tag,
// catalog.Latest when it names none.
func (r Recipe) fromID() string { return recipeFrom.FindStringSubmatch(r.From)[1] }
func (r Recipe) fromTag() string {
	if tag := recipeFrom.FindStringSubmatch(r.From)[2]; tag != "" {
		return tag
	}
	return catalog.Latest
}

// setupFile is the name of the setup of the recipe, for its system.
func (r Recipe) setupFile() string {
	if r.System == "windows" {
		return windowsSetupFile
	}
	return setupFile
}

func (r Recipe) validate() error {
	text := func(s string, max int) bool {
		return utf8.RuneCountInString(s) <= max && strings.TrimSpace(s) == s && strings.IndexFunc(s, unicode.IsControl) < 0
	}
	switch {
	case r.Storage != "" && r.Storage != catalog.StorageCommon && r.Storage != catalog.StoragePersonal:
		return errors.New("stockage : common ou personal")
	case !recipeID.MatchString(r.ID):
		return errors.New("id : des minuscules, des chiffres et des tirets")
	case r.Name == "" || !text(r.Name, 64):
		return errors.New("name")
	case !text(r.Description, 280):
		return errors.New("description")
	case r.System != "linux" && r.System != "windows":
		return errors.New(`system : "linux" ou "windows"`)
	case r.System == "windows" && (r.Source == nil || r.Drivers == nil || r.From != ""):
		// No layer for Windows yet: one islet, from its discs.
		return errors.New("windows : source, le disque de Windows, et drivers, celui de virtio-win, sans from")
	case r.System == "linux" && r.Drivers != nil:
		return errors.New("drivers : pour Windows seulement")
	case (r.Source == nil) == (r.From == ""):
		return errors.New("source ou from, l’un des deux")
	case r.From != "" && !recipeFrom.MatchString(r.From):
		return errors.New("from : l’identifiant d’un îlot, avec son étiquette, comme debian:13")
	case r.From != "" && r.fromID() == r.ID:
		return errors.New("from : un autre îlot que lui")
	case len(r.Tags) > catalog.MaxTags:
		return errors.New("tags : trop d’étiquettes")
	}
	for i, tag := range r.Tags {
		if !validTag(tag) || slices.Contains(r.Tags[:i], tag) {
			return fmt.Errorf("tags : %q n’est pas une étiquette", tag)
		}
	}
	for name, f := range map[string]*Source{"source": r.Source, "drivers": r.Drivers} {
		if f == nil {
			continue
		}
		if _, err := CheckURL(f.URL); err != nil {
			return fmt.Errorf("%s.url : %w", name, err)
		}
		if (f.SHA512 == "") == (f.SHA256 == "") || (f.SHA512 != "" && !hex128.MatchString(f.SHA512)) || (f.SHA256 != "" && !hex64.MatchString(f.SHA256)) {
			return fmt.Errorf("%s : sha512 ou sha256, en hexadécimal minuscule", name)
		}
	}
	return nil
}

// BuildOptions are the choices of a build: the folder of the files made,
// where the islets others start from are too, From the file of the islet it
// starts from (Out/<id>.atoll when empty, whole or in parts, else an image
// kept in one of the folders of Kept whose manifest one of Keys, or Key,
// signs), the key and publisher that sign them, and where the console of
// the VM goes.
type BuildOptions struct {
	Out       string
	From      string
	Kept      []string
	Keys      []isletfile.Key
	Key       ed25519.PrivateKey
	Publisher string
	Log       io.Writer
}

// Build builds the islet of the recipe in dir and returns its file, in Out
// under its identifier. The islet stays in the store, to see what went
// wrong or to change it by hand; a second build of it needs it deleted.
func (s *Store) Build(ctx context.Context, dir string, o BuildOptions) (string, error) {
	r, err := ReadRecipe(dir)
	if err != nil {
		return "", err
	}
	if o.Log == nil {
		o.Log = io.Discard
	}
	if (o.Key == nil) != (o.Publisher == "") {
		return "", errors.New("Une clé va avec son éditeur.")
	}
	if err := os.MkdirAll(o.Out, 0o755); err != nil {
		return "", err
	}
	logf := func(format string, args ...any) { fmt.Fprintf(o.Log, "osixia-atoll-islet: "+format+"\n", args...) }
	opts := Options{Name: r.Name, System: r.System, DiskGiB: r.DiskGiB, MemoryMiB: r.MemoryMiB, CPUs: r.CPUs, Screens: r.Screens, Ephemeral: r.Ephemeral}
	windows := r.System == "windows"
	switch {
	case windows:
		logf("disque de Windows %s", r.Source.URL)
		if opts.Install, err = s.sourceImage(ctx, *r.Source, ".iso"); err != nil {
			return "", err
		}
		logf("disque de virtio-win %s", r.Drivers.URL)
		if opts.Drivers, err = s.sourceImage(ctx, *r.Drivers, ".iso"); err != nil {
			return "", err
		}
	case r.Source != nil:
		logf("image de départ %s", r.Source.URL)
		if opts.Disk, err = s.sourceImage(ctx, *r.Source, ".qcow2"); err != nil {
			return "", err
		}
	default:
		// Those it stands on are first in the images kept by this tool, then
		// in those of Atoll.
		kept := append([]string{filepath.Join(s.Dir, parentsDir)}, o.Kept...)
		opts.From = o.From
		if opts.From == "" {
			opts.From = filepath.Join(o.Out, r.fromID()+isletfile.Extension)
			if !hasIslet(opts.From) {
				keys := o.Keys
				if o.Key != nil {
					keys = append(slices.Clone(keys), isletfile.Key{Publisher: o.Publisher, Public: o.Key.Public().(ed25519.PublicKey)})
				}
				k, err := chooseKept(keptIslets(kept, r.fromID(), keys), r.fromID(), r.fromTag())
				if errors.Is(err, os.ErrNotExist) {
					return "", fmt.Errorf("%s n’est pas encore construit dans %s, ni gardé sur cet ordinateur.", r.fromID(), o.Out)
				} else if err != nil {
					return "", err
				}
				opts.From, opts.fromKept = k.dir, true
				logf("îlot de départ %s version %s de %s, gardé dans %s", r.fromID(), k.m.Version, k.m.Publisher.ID, filepath.Dir(k.dir))
			}
		} else if !hasIslet(opts.From) {
			return "", fmt.Errorf("%s n’est pas encore construit dans %s.", r.fromID(), o.Out)
		}
		if !opts.fromKept {
			logf("îlot de départ %s", opts.From)
		}
		// Those it stands on first, found beside it by the print of their
		// disk.
		if err := s.useParentsBeside(ctx, isletSource{path: opts.From, kept: opts.fromKept}, o.Out, kept); err != nil {
			return "", err
		}
	}
	p, err := s.New(ctx, opts)
	if err != nil {
		return "", err
	}
	logf("îlot %s créé", p.Slug)
	if r.Source != nil && !windows {
		if err := s.grow(ctx, p.Slug, r.DiskGiB); err != nil {
			return "", err
		}
	}
	seed, err := s.seed(dir, r)
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(seed)

	logf("construction")
	if err := s.buildStart(ctx, p.Slug, OpenOptions{Seed: seed, Build: "build"}, buildWithin, o.Log); err != nil {
		return "", err
	}
	if windows {
		// Installed: its discs are no longer needed.
		if err := s.update(p.Slug, func(p *Project) { p.Install, p.Drivers = "", "" }); err != nil {
			return "", err
		}
	}
	logf("vérification : la session s’ouvre et le service Osixia Atoll répond")
	if err := s.checkStart(ctx, p.Slug, o.Log, filepath.Join(o.Out, r.ID+".check.ppm"), false); err != nil {
		return "", err
	}
	logf("finition")
	if err := s.buildStart(ctx, p.Slug, OpenOptions{Build: "finish"}, finishWithin, o.Log); err != nil {
		return "", err
	}
	out := filepath.Join(o.Out, r.ID+isletfile.Extension)
	logf("export %s", out)
	err = s.Pack(ctx, p.Slug, PackOptions{Out: out, Description: r.Description, VersionFromDisk: true, Key: o.Key, Publisher: o.Publisher, Islet: r.ID}, func(Progress) {})
	if err != nil {
		return "", err
	}
	// Its working copy goes, its space with it: the file holds it all. One
	// that failed stays, to look at.
	if err := s.Delete(p.Slug); err != nil {
		logf("copie de travail %s gardée : %v", p.Slug, err)
	}
	return out, nil
}

// sourceImage downloads the cloud image or the disc of src once, kept under
// its print with ext, and checks it each time.
func (s *Store) sourceImage(ctx context.Context, src Source, ext string) (string, error) {
	want, sum := src.SHA512, sha512.New()
	if want == "" {
		want, sum = src.SHA256, sha256.New()
	}
	folder := filepath.Join(s.Dir, imagesDir)
	if err := os.MkdirAll(folder, 0o700); err != nil {
		return "", err
	}
	kept := filepath.Join(folder, want+ext)
	if _, err := os.Stat(kept); err == nil {
		if ok, err := matches(kept, sum, want); err != nil || ok {
			return kept, err
		}
		os.Remove(kept)
		sum.Reset()
	}
	path, err := s.Download(ctx, src.URL, func(DownloadProgress) {})
	if err != nil {
		return "", err
	}
	ok, err := matches(path, sum, want)
	if err != nil || !ok {
		os.Remove(path)
		if err == nil {
			err = errors.New("L’image de départ ne correspond pas à l’empreinte de la recette.")
		}
		return "", err
	}
	return kept, os.Rename(path, kept)
}

func matches(path string, sum gohash.Hash, want string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	if _, err := io.Copy(sum, f); err != nil {
		return false, err
	}
	return hex.EncodeToString(sum.Sum(nil)) == want, nil
}

// grow gives the disk copied from a cloud image the capacity of the
// recipe: its system grows its partition at its first start.
func (s *Store) grow(ctx context.Context, slug string, gib int) error {
	p, err := s.Get(slug)
	if err != nil {
		return err
	}
	dir, err := s.dir(p.Slug)
	if err != nil {
		return err
	}
	if gib < 1 {
		gib = 40
	}
	out, err := exec.CommandContext(ctx, qemuImg, "resize", "-q", "-f", "qcow2", filepath.Join(dir, diskFile), strconv.Itoa(gib)+"G").CombinedOutput()
	if err != nil {
		return fmt.Errorf("Le disque n’a pas pu être agrandi : %w: %.300s", err, out)
	}
	return nil
}

// seed makes the folder of the disc "cidata": what cloud-init reads, or for
// Windows the answers of its setup, the script of the build, the setup of
// the recipe and its files.
func (s *Store) seed(dir string, r Recipe) (string, error) {
	seed, err := os.MkdirTemp("", "osixia-atoll-build-seed-")
	if err != nil {
		return "", err
	}
	write := func(name string, b []byte, mode os.FileMode) error {
		return os.WriteFile(filepath.Join(seed, name), b, mode)
	}
	if r.System == "windows" {
		err = s.windowsSeed(seed, dir, write)
		if err == nil {
			err = recipeFiles(dir, seed)
		}
		if err != nil {
			os.RemoveAll(seed)
			return "", err
		}
		return seed, nil
	}
	// The build runs in a unit of its own: an upgrade of cloud-init restarts
	// its services, which would end it with them.
	userData := "#cloud-config\n" +
		"runcmd:\n" +
		"  - [bash, -c, 'mkdir -p /run/osixia-atoll-build/seed && mount -o ro LABEL=" + seedLabel + " /run/osixia-atoll-build/seed && exec systemd-run --unit=osixia-atoll-build-run --no-block bash /run/osixia-atoll-build/seed/osixia-atoll-build.sh build']\n"
	setup, err := os.ReadFile(filepath.Join(dir, setupFile))
	if err == nil {
		err = errors.Join(write("meta-data", []byte("instance-id: osixia-atoll-build-"+r.ID+"\nlocal-hostname: "+r.ID+"\n"), 0o644),
			write("user-data", []byte(userData), 0o644), write("osixia-atoll-build.sh", buildScript, 0o755), write(setupFile, setup, 0o755))
	}
	if err == nil {
		err = recipeFiles(dir, seed)
	}
	if err != nil {
		os.RemoveAll(seed)
		return "", err
	}
	return seed, nil
}

// recipeFiles copies the files of the recipe in dir and the common/ beside
// it to the seed, within one bound.
func recipeFiles(dir, seed string) error {
	var total int64
	if err := copyFiles(filepath.Join(dir, filesDir), filepath.Join(seed, filesDir), &total); err != nil {
		return err
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	return copyFiles(filepath.Join(filepath.Dir(abs), commonDir), filepath.Join(seed, commonDir), &total)
}

// The answers of the Windows setup (guest/autounattend.xml): the French
// evaluation disc and its only image, a build account opened at the first
// logon, removed by the finish, the drives where the discs may be.
var windowsAnswers = struct {
	Language, Keyboard, TimeZone, Computer, Account, Image string
	Drives                                                 []string
}{"fr-FR", "040c:0000040c", "Romance Standard Time", "OSIXIA-ATOLL", "atoll-build", "1", []string{"D", "E", "F", "G", "H", "I", "J"}}

// windowsSeed writes to the seed the answers of the Windows setup, the
// script of the build, those of the first start of each islet, and the
// setup.ps1 of the recipe in dir.
func (s *Store) windowsSeed(seed, dir string, write func(string, []byte, os.FileMode) error) error {
	t, err := template.New("autounattend").Parse(autounattend)
	if err != nil {
		return err
	}
	var answers bytes.Buffer
	if err := t.Execute(&answers, windowsAnswers); err != nil {
		return err
	}
	setup, err := os.ReadFile(filepath.Join(dir, windowsSetupFile))
	if err != nil {
		return err
	}
	return errors.Join(write("autounattend.xml", answers.Bytes(), 0o644), write("osixia-atoll-build.ps1", windowsBuildScript, 0o644),
		write("osixia-atoll-oobe.xml", windowsOOBE, 0o644), write(windowsSetupFile, setup, 0o644))
}

// copyFiles copies the files of a recipe, without following a link out of
// them, adding their size to total, bounded.
func copyFiles(from, to string, total *int64) error {
	if _, err := os.Lstat(from); errors.Is(err, os.ErrNotExist) {
		return os.Mkdir(to, 0o755)
	}
	return filepath.WalkDir(from, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(from, path)
		target := filepath.Join(to, rel)
		switch {
		case d.IsDir():
			return os.MkdirAll(target, 0o755)
		case d.Type().IsRegular():
			info, err := d.Info()
			if err != nil {
				return err
			}
			if *total += info.Size(); *total > maxSeed {
				return errors.New("Les fichiers de la recette dépassent 1 Gio.")
			}
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			return os.WriteFile(target, b, info.Mode().Perm())
		default:
			return fmt.Errorf("Les fichiers de la recette ne contiennent que des dossiers et des fichiers : %s", rel)
		}
	})
}

// RecipePrint is the print of the recipe of dir and of what it shares
// (common/ beside it): what it would build, by which a release knows what
// changed. Read as the build copies it, a link refused.
func RecipePrint(dir string) (string, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	sum := sha256.New()
	var total int64
	add := func(name, path string) error {
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if total += int64(len(b)); total > maxSeed {
			return errors.New("Les fichiers de la recette dépassent 1 Gio.")
		}
		var size [8]byte
		binary.BigEndian.PutUint64(size[:], uint64(len(b)))
		sum.Write([]byte(name + "\x00"))
		sum.Write(size[:])
		sum.Write(b)
		return nil
	}
	tree := func(prefix, root string) error {
		if _, err := os.Lstat(root); errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			rel, _ := filepath.Rel(root, path)
			if !d.Type().IsRegular() {
				return fmt.Errorf("Les fichiers de la recette ne contiennent que des dossiers et des fichiers : %s", rel)
			}
			return add(prefix+filepath.ToSlash(rel), path)
		})
	}
	r, err := ReadRecipe(abs)
	if err != nil {
		return "", err
	}
	for _, name := range []string{RecipeFile, r.setupFile()} {
		if err := add(name, filepath.Join(abs, name)); err != nil {
			return "", err
		}
	}
	if err := tree(filesDir+"/", filepath.Join(abs, filesDir)); err != nil {
		return "", err
	}
	if err := tree(commonDir+"/", filepath.Join(filepath.Dir(abs), commonDir)); err != nil {
		return "", err
	}
	return hex.EncodeToString(sum.Sum(nil)), nil
}

// buildStart starts the VM in a mode of the build and waits for the guest
// to say it ended well, then for the VM to stop, within.
func (s *Store) buildStart(ctx context.Context, slug string, o OpenOptions, within time.Duration, log io.Writer) error {
	console := &markers{w: log}
	o.Headless, o.Console = true, console
	session, err := s.Open(ctx, slug, o)
	if err != nil {
		return err
	}
	timer := time.NewTimer(within)
	defer timer.Stop()
	select {
	case <-session.Done():
	case <-ctx.Done():
		session.Kill()
		<-session.Done()
		return ctx.Err()
	case <-timer.C:
		session.Kill()
		<-session.Done()
		return fmt.Errorf("La construction n’a pas fini en %s.", within)
	}
	switch console.result() {
	case buildOK:
		return nil
	case buildFailed:
		return errors.New("La recette a échoué : voyez la console ci-dessus.")
	}
	return errors.New("La VM s’est arrêtée sans dire comment la construction a fini.")
}

// checkStart starts the islet as Atoll will, and waits for the service to
// answer in the session of the person, then stops it. Without an answer,
// what its screen shows is written to screen, to see why.
func (s *Store) checkStart(ctx context.Context, slug string, log io.Writer, screen string, checkCapabilities bool) error {
	session, err := s.Open(ctx, slug, OpenOptions{Headless: true, Console: log})
	if err != nil {
		return err
	}
	timer := time.NewTimer(checkWithin)
	defer timer.Stop()
	select {
	case <-session.GuestAgent():
	case <-session.Done():
		return errors.New("L’îlot s’est arrêté avant que le service Osixia Atoll réponde.")
	case <-ctx.Done():
		session.Kill()
		<-session.Done()
		return ctx.Err()
	case <-timer.C:
		if abs, err := filepath.Abs(screen); screen != "" && err == nil && session.Screendump(ctx, abs) == nil {
			fmt.Fprintf(log, "osixia-atoll-islet: écran de la VM : %s\n", abs)
		}
		session.Kill()
		<-session.Done()
		return fmt.Errorf("Le service Osixia Atoll n’a pas répondu en %s : la recette ouvre-t-elle une session automatiquement ?", checkWithin)
	}
	if err := session.StopWithin(context.WithoutCancel(ctx), 3*time.Minute); err != nil {
		session.Kill()
		<-session.Done()
		return err
	}
	if checkCapabilities {
		return qualifyGuest(session.guestHello)
	}
	return nil
}

// markers copies the console to w and keeps the last end the guest said.
type markers struct {
	w    io.Writer
	mu   sync.Mutex
	last string
	line []byte
}

func (m *markers) Write(b []byte) (int, error) {
	_, _ = m.w.Write(b)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.line = append(m.line, b...)
	scanner := bufio.NewScanner(bytes.NewReader(m.line))
	rest := 0
	for scanner.Scan() {
		switch strings.TrimSpace(scanner.Text()) {
		case buildOK, buildFailed:
			m.last = strings.TrimSpace(scanner.Text())
		}
	}
	if i := bytes.LastIndexByte(m.line, '\n'); i >= 0 {
		rest = i + 1
	}
	m.line = append([]byte{}, m.line[rest:]...)
	if len(m.line) > 4096 {
		m.line = m.line[len(m.line)-4096:]
	}
	return len(b), nil
}

func (m *markers) result() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if t := strings.TrimSpace(string(m.line)); t == buildOK || t == buildFailed {
		return t
	}
	return m.last
}
