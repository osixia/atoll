package builder

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/osixia/atoll/contracts/catalog"
)

// GitLab is where a catalog is published (ARCHITECTURE.md 12.9): the
// generic package registry of a project, Project its API address
// (https://gitlab.example.org/api/v4/projects/ID), under Package and
// Version; the catalog also under Current, an address that does not change
// from one version to the next. JobToken is the token of a CI job, else
// Token that of a person.
type GitLab struct {
	Project  string
	Package  string
	Version  string
	Current  string
	JobToken string
	Token    string
	// client replaces the HTTP client in tests.
	client *http.Client
}

var packageName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+~-]{0,254}$`)

// folder gives the address of the files of version of the package pkg.
func (g GitLab) folder(pkg, version string) string {
	return strings.TrimSuffix(g.Project, "/") + "/packages/generic/" + url.PathEscape(pkg) + "/" + url.PathEscape(version) + "/"
}

// PublishMirror is the address where the files of this version will be, for the
// catalog to name them.
func (g GitLab) PublishMirror() (string, error) {
	u, err := url.Parse(g.Project)
	switch {
	case err != nil || u.Scheme != "https" || u.Host == "" || !strings.Contains(u.Path, "/api/v4/projects/"):
		return "", errors.New("Donnez l’adresse d’API du projet : https://…/api/v4/projects/ID.")
	case !packageName.MatchString(g.Package) || !packageName.MatchString(g.Version) || (g.Current != "" && !packageName.MatchString(g.Current)):
		return "", errors.New("Le paquet et les versions : des lettres, des chiffres, des points et des tirets.")
	case g.JobToken == "" && g.Token == "":
		return "", errors.New("Il faut un jeton : celui du job (CI_JOB_TOKEN) ou le vôtre (GITLAB_TOKEN).")
	}
	return g.folder(g.Package, g.Version), nil
}

// Upload sends the parts of the catalog c of dir, then the catalog and its
// signature, under the version and under Current. The parts first: a
// catalog never names a file that is not there yet.
func (g GitLab) Upload(ctx context.Context, dir string, c catalog.Catalog, log io.Writer) error {
	if _, err := g.PublishMirror(); err != nil {
		return err
	}
	var names []string
	for _, it := range c.Items {
		for _, p := range it.Parts {
			last := p.URLs[len(p.URLs)-1]
			name, err := url.PathUnescape(path.Base(last))
			if err != nil || !packageName.MatchString(name) {
				return fmt.Errorf("nom de fichier %q", last)
			}
			names = append(names, name)
		}
	}
	client := g.client
	if client == nil {
		client = &http.Client{Timeout: 6 * time.Hour}
	}
	send := func(version, name string) error {
		fmt.Fprintf(log, "osixia-atoll-islet: envoi de %s (%s)\n", name, version)
		return g.put(ctx, client, g.folder(g.Package, version)+url.PathEscape(name), filepath.Join(dir, name))
	}
	for _, name := range names {
		if err := send(g.Version, name); err != nil {
			return err
		}
	}
	for _, version := range []string{g.Version, g.Current} {
		if version == "" {
			continue
		}
		for _, name := range []string{catalog.PublicFile, catalog.File, catalog.SignatureFile} {
			if err := send(version, name); err != nil {
				return err
			}
		}
	}
	return nil
}

func (g GitLab) put(ctx context.Context, client *http.Client, address, file string) error {
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPut, address, f)
	if err != nil {
		return err
	}
	request.ContentLength = info.Size()
	if g.JobToken != "" {
		request.Header.Set("JOB-TOKEN", g.JobToken)
	} else {
		request.Header.Set("PRIVATE-TOKEN", g.Token)
	}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusCreated && response.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(response.Body, 300))
		return fmt.Errorf("%s : GitLab a répondu %d : %s", filepath.Base(file), response.StatusCode, body)
	}
	return nil
}
