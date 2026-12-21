// osixia-atoll-islet creates islets autonomously or on an Atoll station through the
// agent's dedicated network (ARCHITECTURE.md 12.8). The commands do
// the same things for those who prefer them. It has no privileges of its own.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/contracts/isletfile"
	"github.com/osixia/atoll/ui/internal/builder"
	"github.com/osixia/atoll/ui/internal/catalogs"
	"github.com/osixia/atoll/ui/internal/personal"
	"github.com/osixia/atoll/ui/internal/portals"
)

func usage() {
	fmt.Fprint(os.Stderr, `Crée des îlots pour Osixia Atoll.

  osixia-atoll-islet                  ouvre la fenêtre
  osixia-atoll-islet new NOM [...]    crée un îlot et l'ouvre
  osixia-atoll-islet open NOM [...]   ouvre un îlot
  osixia-atoll-islet export NOM [...] l'exporte dans un fichier
  osixia-atoll-islet list             liste les îlots
  osixia-atoll-islet delete NOM       supprime un îlot
  osixia-atoll-islet download ADRESSE télécharge un fichier d'installation
  osixia-atoll-islet browse ADRESSE   ouvre une page dans le navigateur d'Atoll
  osixia-atoll-islet keygen FICHIER   crée une clé de signature et sa partie publique (.pub)
  osixia-atoll-islet check NOM      démarre un îlot local pour vérifier son service
  osixia-atoll-islet build RECETTE    construit un îlot depuis sa recette, sans écran
  osixia-atoll-islet publish DOSSIER  signe le catalogue des îlots d'un dossier et le publie
  osixia-atoll-islet release RECETTES  construit ce qui a changé et le publie dans un registre (-to)
  osixia-atoll-islet tag ID VERSION TAG  pose un tag sur une version publiée, ou l'y déplace
  osixia-atoll-islet mirror ADRESSE DOSSIER [-islet ID[:TAG]]...  copie un catalogue et tous les îlots ou ceux choisis avec leurs bases

Chaque commande détaille ses options avec -h.
`)
}

// Where the packages put what the tool uses (ARCHITECTURE.md 13.3): the
// guest agents and their update packages (osixia-atoll-guest-tools), the
// viewer and the downloader (osixia-atoll-viewer, osixia-atoll-fetch).
const (
	installedTools    = "/usr/lib/osixia-atoll"
	installedServices = "/usr/libexec/osixia-atoll"
)

// store takes the guest agents beside the tool, as make build and the
// development session leave them, else those of the package.
func store() *builder.Store {
	tools := installedTools
	if exe, err := os.Executable(); err == nil {
		if _, err := os.Stat(filepath.Join(filepath.Dir(exe), "osixia-atoll-guest-agent")); err == nil {
			tools = filepath.Dir(exe)
		}
	}
	return &builder.Store{Dir: builder.DefaultDir(), Tools: tools}
}

func main() {
	portals.Disable()
	// The viewer and the downloader are services, never in the PATH of a
	// terminal: after what the PATH gives, as in the session of Atoll or
	// of development, those of the packages.
	os.Setenv("PATH", strings.TrimPrefix(os.Getenv("PATH")+string(os.PathListSeparator)+installedServices, string(os.PathListSeparator)))
	log.SetFlags(0)
	if len(os.Args) < 2 {
		supervise()
		return
	}
	var err error
	args := os.Args[2:]
	switch os.Args[1] {
	case windowCommand:
		ui()
	case "new":
		err = newIslet(args)
	case "open":
		err = openIslet(args)
	case "export", "pack":
		err = packIslet(args)
	case "list":
		err = list()
	case "delete":
		if len(args) != 1 {
			usage()
			os.Exit(2)
		}
		err = store().Delete(args[0])
	case "check":
		err = checkIslet(args)
	case "build":
		err = buildIslet(args)
	case "release":
		err = releaseIslets(args)
	case "tag":
		err = tagIslet(args)
	case "mirror":
		err = mirrorCatalog(args)
	case "publish", "catalog":
		err = makeCatalog(args)
	case "keygen":
		err = keygen(args)
	case "download":
		err = download(args)
	case "browse":
		err = browse(args)
	case "-h", "--help", "help":
		usage()
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		log.Fatal(err)
	}
}

// split takes the name before the options, which flag leaves at the end.
func split(fs *flag.FlagSet, args []string) (string, error) {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return "", errors.New("Donnez le nom de l’îlot.")
	}
	return args[0], fs.Parse(args[1:])
}

// download fetches an installation file, as the window does, and prints its
// path.
func download(args []string) error {
	if len(args) != 1 {
		usage()
		os.Exit(2)
	}
	if err := ready(); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	path, err := store().Download(ctx, args[0], func(p builder.DownloadProgress) {
		if p.Total > 0 {
			fmt.Fprintf(os.Stderr, "\r%d %%", p.Received*100/p.Total)
		} else {
			fmt.Fprintf(os.Stderr, "\r%d Mo", p.Received>>20)
		}
	})
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return err
	}
	fmt.Println(path)
	return nil
}

// browse opens a page in the browser of Atoll, on an Atoll station, and
// prints the path of the file downloaded there.
func browse(args []string) error {
	if len(args) != 1 {
		usage()
		os.Exit(2)
	}
	if err := ready(); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	path, err := store().Browse(ctx, args[0], func() { fmt.Fprintln(os.Stderr, "Navigateur ouvert : téléchargez-y le fichier.") })
	if err != nil {
		return err
	}
	if path == "" {
		return errors.New("Aucun fichier téléchargé.")
	}
	fmt.Println(path)
	return nil
}

func ready() error {
	missing, err := builder.Check()
	if err != nil {
		return err
	}
	switch {
	case len(missing.Packages) > 0:
		return fmt.Errorf("Il manque sur cet ordinateur : sudo apt install %s", strings.Join(missing.Packages, " "))
	case missing.KVM == "denied":
		return errors.New("Ce compte n’a pas accès à la virtualisation : sudo usermod -aG kvm \"$USER\", puis rouvrez votre session.")
	case missing.KVM == "off":
		return errors.New("La virtualisation est désactivée : activez-la dans les réglages de démarrage de cet ordinateur (BIOS).")
	}
	return nil
}

func newIslet(args []string) error {
	fs := flag.NewFlagSet("new", flag.ExitOnError)
	var o builder.Options
	fs.StringVar(&o.System, "system", "linux", "linux ou windows")
	fs.StringVar(&o.Install, "iso", "", "fichier d'installation du système")
	fs.StringVar(&o.Drivers, "drivers", "", "Windows : fichier des pilotes virtio-win")
	fs.StringVar(&o.Disk, "from-disk", "", "partir de la copie de ce disque qcow2, au lieu d'une installation")
	fs.StringVar(&o.From, "from", "", "partir de cet îlot (fichier .atoll), au lieu d'une installation : l'îlot s'exporte en couche")
	fs.IntVar(&o.DiskGiB, "disk", 0, "capacité du disque, en Gio")
	fs.IntVar(&o.MemoryMiB, "memory", 0, "mémoire, en Mio")
	fs.IntVar(&o.CPUs, "cpus", 0, "processeurs")
	fs.IntVar(&o.Screens, "screens", 0, "écrans dans Atoll")
	files := fs.String("files", "", "dossier à montrer à la VM")
	headless := fs.Bool("headless", false, "sans fenêtre")
	name, err := split(fs, args)
	if err != nil {
		return err
	}
	if err := ready(); err != nil {
		return err
	}
	o.Name = name
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	p, err := store().New(ctx, o)
	if err != nil {
		return err
	}
	fmt.Printf("Îlot %s créé.\n", p.Slug)
	return run(ctx, p.Slug, *files, *headless)
}

func openIslet(args []string) error {
	fs := flag.NewFlagSet("open", flag.ExitOnError)
	files := fs.String("files", "", "dossier à montrer à la VM")
	headless := fs.Bool("headless", false, "sans fenêtre")
	name, err := split(fs, args)
	if err != nil {
		return err
	}
	if err := ready(); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return run(ctx, name, *files, *headless)
}

// run keeps the VM open. A first Ctrl+C asks its system to stop, a second cuts it.
func run(ctx context.Context, slug, files string, headless bool) error {
	session, err := store().Open(context.Background(), slug, builder.OpenOptions{Files: files, Headless: headless})
	if err != nil {
		return err
	}
	fmt.Println("La VM est ouverte. Éteignez son système pour finir.")
	go func() {
		<-session.GuestAgent()
		fmt.Println("Le service Osixia Atoll répond.")
	}()
	select {
	case <-session.Done():
	case <-ctx.Done():
		// A second Ctrl+C ends this tool, and QEMU with it.
		signal.Reset(os.Interrupt, syscall.SIGTERM)
		fmt.Println("Extinction demandée à la VM, 90 s au plus : son système peut poser une question dans sa fenêtre. Ctrl+C pour la couper tout de suite.")
		if err := session.StopWithin(context.Background(), 90*time.Second); err != nil {
			session.Kill()
			<-session.Done()
			return err
		}
	}
	return session.Err()
}

func packIslet(args []string) error {
	fs := flag.NewFlagSet("export", flag.ExitOnError)
	var o builder.PackOptions
	fs.StringVar(&o.Out, "out", "", "fichier à écrire, en "+isletfile.Extension)
	fs.StringVar(&o.Description, "description", "", "description de l'îlot")
	fs.StringVar(&o.Version, "version", "", "version de l'îlot")
	fs.StringVar(&o.Publisher, "publisher", "", "éditeur, avec une clé")
	fs.StringVar(&o.Islet, "islet", "", "identifiant de l'îlot chez l'éditeur, avec une clé")
	fs.BoolVar(&o.WithoutGuestAgent, "without-guest-agent", false, "exporter même si le service n'a jamais répondu")
	keyFile := fs.String("key", "", "clé de signature (keygen)")
	name, err := split(fs, args)
	if err != nil {
		return err
	}
	if o.Out == "" {
		return errors.New("Donnez le fichier à écrire avec -out.")
	}
	if *keyFile != "" {
		if o.Key, err = readKey(*keyFile); err != nil {
			return err
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	last := builder.Phase("")
	err = store().Pack(ctx, name, o, func(p builder.Progress) {
		if p.Phase != last {
			last = p.Phase
			fmt.Printf("%s…\n", map[builder.Phase]string{builder.PhaseChecking: "Vérification", builder.PhaseCompacting: "Compression du disque", builder.PhaseWriting: "Écriture du fichier"}[p.Phase])
		}
	})
	if err != nil {
		return err
	}
	fmt.Println(o.Out)
	return nil
}

func list() error {
	projects, err := store().List()
	if err != nil {
		return err
	}
	for _, p := range projects {
		state := "éteint"
		if p.Running {
			state = "ouvert"
		}
		fmt.Printf("%-24s %-8s %-7s %6.1f Gio  service %v  %s\n", p.Slug, p.System, state, float64(p.DiskBytes)/(1<<30), p.GuestAgentSeen, p.Name)
	}
	return nil
}

// keygen writes a new key, its secret readable by the person alone, and its
// public part beside it, as ssh-keygen does: osixia.key or osixia gives
// osixia.pub. It prints the public part too, the one a station trusts.
func keygen(args []string) error {
	if len(args) != 1 {
		return errors.New("Donnez le fichier de la clé.")
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	pub := strings.TrimSuffix(args[0], ".key") + ".pub"
	if _, err := os.Lstat(pub); err == nil {
		return fmt.Errorf("%s existe déjà.", pub)
	}
	if err := writeNew(args[0], hex.EncodeToString(private.Seed())+"\n", 0o600); err != nil {
		return err
	}
	if err := writeNew(pub, hex.EncodeToString(public)+"\n", 0o644); err != nil {
		os.Remove(args[0])
		return err
	}
	fmt.Println(hex.EncodeToString(public))
	return nil
}

// writeNew writes a file that must not exist yet.
func writeNew(path, text string, mode os.FileMode) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	_, err = file.WriteString(text)
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		os.Remove(path)
	}
	return err
}

func readKey(path string) (ed25519.PrivateKey, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("Cette clé est lisible par d’autres : réservez-la à votre compte (chmod 600).")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	seed, err := hex.DecodeString(strings.TrimSpace(string(data)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("Cette clé n’est pas lisible.")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// mirrors gathers the addresses given with -mirror, in order.
type mirrors []string

func (m *mirrors) String() string     { return strings.Join(*m, ",") }
func (m *mirrors) Set(s string) error { *m = append(*m, s); return nil }

// makeCatalog signs the catalog of the islet files of a folder
// (ARCHITECTURE.md 12.9), to copy where -mirror says, as it is on a USB
// key, or sends it to the package registry of a GitLab project (-gitlab),
// the token in CI_JOB_TOKEN or GITLAB_TOKEN, never on the command line.
func makeCatalog(args []string) error {
	fs := flag.NewFlagSet("publish", flag.ExitOnError)
	var lab builder.GitLab
	fs.StringVar(&lab.Project, "gitlab", "", "adresse d'API du projet GitLab où publier : https://…/api/v4/projects/ID")
	fs.StringVar(&lab.Package, "package", "islets", "nom du paquet dans GitLab")
	fs.StringVar(&lab.Version, "version", "", "version publiée, dans GitLab")
	fs.StringVar(&lab.Current, "current", "current", "version qui garde toujours le dernier catalogue, dans GitLab")
	var o builder.CatalogOptions
	fs.StringVar(&o.Publisher, "publisher", "", "éditeur, comme dans les fichiers de ses îlots")
	fs.StringVar(&o.Name, "name", "", "nom du catalogue, montré dans Atoll")
	keyFile := fs.String("key", "", "clé de signature (keygen)")
	var addresses mirrors
	fs.Var(&addresses, "mirror", "adresse https du dossier des fichiers, une fois par miroir, la première essayée d'abord")
	dir, err := split(fs, args)
	if err != nil {
		return err
	}
	if *keyFile == "" || o.Publisher == "" || o.Name == "" {
		return errors.New("Donnez la clé (-key), l'éditeur (-publisher) et le nom (-name).")
	}
	if o.Key, err = readKey(*keyFile); err != nil {
		return err
	}
	o.Mirrors = addresses
	if lab.Project != "" {
		lab.JobToken, lab.Token = os.Getenv("CI_JOB_TOKEN"), os.Getenv("GITLAB_TOKEN")
		mirror, err := lab.PublishMirror()
		if err != nil {
			return err
		}
		o.Mirrors = append([]string{mirror}, addresses...)
	}
	c, err := builder.MakeCatalog(dir, o)
	if err != nil {
		return err
	}
	if lab.Project != "" {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		if err := lab.Upload(ctx, dir, c, os.Stdout); err != nil {
			return err
		}
	}
	for _, it := range c.Items {
		fmt.Printf("%-24s %s %s %v, %d partie(s)\n", it.ID, it.Name, it.Version, it.Tags, len(it.Parts))
	}
	fmt.Printf("Catalogue signé : %s\n", filepath.Join(dir, "catalog.json"))
	return nil
}

func checkIslet(args []string) error {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "Usage : osixia-atoll-islet check NOM")
		fmt.Fprintln(fs.Output(), "Démarre puis arrête l’îlot local et vérifie le service et les fonctions qu’il annonce.")
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return errors.New("Donnez le nom d’un îlot local.")
	}
	if err := ready(); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := store().CheckProject(ctx, fs.Arg(0), os.Stdout); err != nil {
		return err
	}
	fmt.Println("Le service répond et annonce la gestion des écrans, les envois de fichiers et sa mise à jour.")
	return nil
}

// buildIslet builds an islet from its recipe, headless (ARCHITECTURE.md
// 12.9): for a CI as for a person, the console of the VM on the output.
func buildIslet(args []string) error {
	fs := flag.NewFlagSet("build", flag.ExitOnError)
	var o builder.BuildOptions
	fs.StringVar(&o.Out, "out", ".", "dossier des fichiers construits, où sont aussi les bases")
	fs.StringVar(&o.Publisher, "publisher", "", "éditeur, avec une clé")
	keyFile := fs.String("key", "", "clé de signature (keygen)")
	recipe, err := split(fs, args)
	if err != nil {
		return err
	}
	if err := ready(); err != nil {
		return err
	}
	if *keyFile != "" {
		if o.Key, err = readKey(*keyFile); err != nil {
			return err
		}
	}
	// Without its file in -out, the islet it starts from may be one Atoll
	// keeps: those of the person, when Atoll started this tool and said
	// where their space is, then those common to the people; its publisher
	// known by the keys Atoll carries.
	personal.Inherit()
	if personal.Settled() {
		o.Kept = append(o.Kept, filepath.Join(personal.Space(), "islets", "references", "images"))
	}
	o.Kept = append(o.Kept, agentipc.Images)
	o.Keys = catalogs.PreinstalledKeys()
	o.Log = os.Stdout
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	out, err := store().Build(ctx, recipe, o)
	if err != nil {
		return err
	}
	fmt.Println(out)
	return nil
}

// mirrorCatalog copies a published catalog and its files into a folder, a
// USB key for a computer without Internet: that of Osixia by default, or
// that of someone else with the key they give (-key).
func mirrorCatalog(args []string) error {
	if len(args) < 2 {
		usage()
		os.Exit(2)
	}
	address, dir := args[0], args[1]
	fs := flag.NewFlagSet("mirror", flag.ExitOnError)
	var selectors []string
	fs.Func("islet", "ID ou ID:TAG à copier avec ses bases (répétable, tous par défaut)", func(selector string) error {
		if selector == "" {
			return errors.New("indiquez un identifiant d’îlot")
		}
		selectors = append(selectors, selector)
		return nil
	})
	key := fs.String("key", "", "clé publique de l'éditeur du catalogue, si ce n'est pas Osixia (64 caractères)")
	if err := fs.Parse(args[2:]); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("Indiquez chaque îlot à copier avec -islet suivi de ID ou ID:TAG.")
	}
	var candidate []byte
	if *key != "" {
		public, err := catalogs.ParseKey(*key)
		if err != nil {
			return err
		}
		candidate = public
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	c, err := store().Mirror(ctx, address, dir, catalogs.PreinstalledKeys(), candidate, os.Stdout, selectors...)
	if err != nil {
		return err
	}
	fmt.Printf("Catalogue « %s » copié dans %s.\n", c.Name, dir)
	return nil
}

// releaseIslets builds the recipes of a folder whose version is not
// published yet and publishes them, with the catalog, in the package
// registry of a GitLab project (ARCHITECTURE.md 12.9): the job of a CI, the
// token in CI_JOB_TOKEN or GITLAB_TOKEN, never on the command line.
func releaseIslets(args []string) error {
	fs := flag.NewFlagSet("release", flag.ExitOnError)
	var o builder.ReleaseOptions
	fs.StringVar(&o.Out, "out", "out", "dossier de travail, où les îlots se construisent")
	to := fs.String("to", "", "registre : un dossier (une clé USB, ce que sert un serveur web) ou l'adresse d'API d'un projet GitLab, https://…/api/v4/projects/ID")
	fs.StringVar(&o.Publisher, "publisher", "", "éditeur, avec une clé")
	fs.StringVar(&o.Name, "name", "", "nom du catalogue, montré dans Atoll (celui du registre s'il en a un)")
	rebuild := fs.String("rebuild", "", "recettes à reconstruire même inchangées, séparées par des virgules, ou all")
	fs.StringVar(&o.Tag, "tag", "", "tag à poser sur ce qui est construit, comme stable")
	keyFile := fs.String("key", "", "clé de signature (keygen)")
	recipes, err := split(fs, args)
	if err != nil {
		return err
	}
	if *keyFile == "" || *to == "" {
		return errors.New("Une publication se signe et va quelque part : donnez la clé (-key) et le registre (-to).")
	}
	if o.Key, err = readKey(*keyFile); err != nil {
		return err
	}
	if err := ready(); err != nil {
		return err
	}
	o.Recipes, o.Log, o.To = recipes, os.Stdout, destination(*to)
	if *rebuild != "" {
		o.Rebuild = strings.Split(*rebuild, ",")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	c, err := store().Release(ctx, o)
	if err != nil {
		return err
	}
	fmt.Printf("Catalogue « %s » : %d fichier(s).\n", c.Name, len(c.Items))
	return nil
}

// tagIslet puts a tag on a version published, or moves it there, the
// catalog signed again, nothing built.
func tagIslet(args []string) error {
	fs := flag.NewFlagSet("tag", flag.ExitOnError)
	var o builder.TagOptions
	fs.StringVar(&o.Architecture, "architecture", "amd64", "architecture de la variante : amd64 ou arm64")
	to := fs.String("to", "", "registre : un dossier ou l'adresse d'API d'un projet GitLab")
	fs.StringVar(&o.Publisher, "publisher", "", "éditeur, avec une clé")
	fs.StringVar(&o.Out, "out", "out", "dossier de travail")
	fs.BoolVar(&o.Remove, "remove", false, "retirer ce tag de cette version")
	keyFile := fs.String("key", "", "clé de signature (keygen)")
	// The islet, its version and the tag before the options, as split.
	if len(args) < 3 || slices.ContainsFunc(args[:3], func(a string) bool { return strings.HasPrefix(a, "-") }) {
		return errors.New("Donnez l'îlot, sa version et le tag : tag debian-13 3f9a1c2b7d04 stable -to … -key ….")
	}
	if err := fs.Parse(args[3:]); err != nil {
		return err
	}
	if *keyFile == "" || *to == "" {
		return errors.New("Un catalogue se signe : donnez la clé (-key) et le registre (-to).")
	}
	var err error
	if o.Key, err = readKey(*keyFile); err != nil {
		return err
	}
	o.ID, o.Version, o.Tag, o.To, o.Log = args[0], args[1], args[2], destination(*to), os.Stdout
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if _, err := builder.Tag(ctx, o); err != nil {
		return err
	}
	fmt.Printf("%s %s : %s.\n", o.ID, o.Version, o.Tag)
	return nil
}

// destination is the registry -to names: the API of a GitLab project, its
// token in CI_JOB_TOKEN or GITLAB_TOKEN, never on the command line; else a
// folder.
func destination(to string) builder.Destination {
	if strings.HasPrefix(to, "https://") {
		return builder.GitLab{Project: to, JobToken: os.Getenv("CI_JOB_TOKEN"), Token: os.Getenv("GITLAB_TOKEN")}
	}
	return builder.Folder(to)
}
