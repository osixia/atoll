package convertrender

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
)

// OfficeTools is LibreOffice, which turns an office document into a PDF,
// then drawn as any PDF.
type OfficeTools struct {
	// Root, when set, is the root LibreOffice runs in (chroot): the image of
	// LibreOffice, read-only, where the folder Work of Tools is seen at the
	// same path.
	Root string
	// Program is oosplash, seen from Root: it starts soffice.bin and starts
	// it again once, as LibreOffice asks the first time a profile is used.
	Program string
	// Timeout bounds the conversion of a document, below the wait of the
	// relay for the pages (filerelay, 2 minutes), the PDF being opened after.
	Timeout time.Duration
}

// VMOffice is LibreOffice in the image of the VM
// (scripts/build-convertvm.sh), mounted at root.
func VMOffice(root string) *OfficeTools {
	return &OfficeTools{Root: root, Program: "/usr/lib/libreoffice/program/oosplash", Timeout: 90 * time.Second}
}

// profileSettings are those of the profile of LibreOffice, made for each
// document and removed after: no macro, of the document or of anywhere
// (DisableMacrosExecution, the highest MacroSecurityLevel, no trusted
// location), no active content (OLE objects, DDE), no link of the
// document followed (BlockUntrustedRefererLinks), the links to other files
// never updated, in Writer (2) as in Calc (1), the exotic formats refused,
// no lock file. The VM has no network.
const profileSettings = `<?xml version="1.0" encoding="UTF-8"?>
<oor:items xmlns:oor="http://openoffice.org/2001/registry" xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
<item oor:path="/org.openoffice.Office.Common/Security/Scripting"><prop oor:name="DisableMacrosExecution" oor:op="fuse"><value>true</value></prop></item>
<item oor:path="/org.openoffice.Office.Common/Security/Scripting"><prop oor:name="MacroSecurityLevel" oor:op="fuse"><value>3</value></prop></item>
<item oor:path="/org.openoffice.Office.Common/Security/Scripting"><prop oor:name="DisableActiveContent" oor:op="fuse"><value>true</value></prop></item>
<item oor:path="/org.openoffice.Office.Common/Security/Scripting"><prop oor:name="DisableOLEAutomation" oor:op="fuse"><value>true</value></prop></item>
<item oor:path="/org.openoffice.Office.Common/Security/Scripting"><prop oor:name="BlockUntrustedRefererLinks" oor:op="fuse"><value>true</value></prop></item>
<item oor:path="/org.openoffice.Office.Common/Security"><prop oor:name="LoadExoticFileFormats" oor:op="fuse"><value>0</value></prop></item>
<item oor:path="/org.openoffice.Office.Common/Misc"><prop oor:name="UseLocking" oor:op="fuse"><value>false</value></prop></item>
<item oor:path="/org.openoffice.Office.Writer/Content/Update"><prop oor:name="Link" oor:op="fuse"><value>2</value></prop></item>
<item oor:path="/org.openoffice.Office.Calc/Content/Update"><prop oor:name="Link" oor:op="fuse"><value>1</value></prop></item>
</oor:items>
`

// officeDocument is an office document turned into a PDF; closed, the PDF
// is removed.
type officeDocument struct {
	Document
	dir string
}

func (d officeDocument) Close() {
	d.Document.Close()
	_ = os.RemoveAll(d.dir)
}

// openOffice converts the office document of path, of format kind, into a
// PDF with LibreOffice, then opens that PDF.
func openOffice(ctx context.Context, path string, kind Office, t Tools) (Document, error) {
	if t.Office == nil {
		return nil, fail(reasonUnsupported, "no LibreOffice")
	}
	dir := filepath.Join(t.Work, "office")
	_ = os.RemoveAll(dir)
	pdf, err := t.office(ctx, path, kind, dir)
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, err
	}
	doc, err := openPDF(ctx, pdf, t)
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, err
	}
	return officeDocument{doc, dir}, nil
}

// office runs LibreOffice on the document, with a profile of its own, in
// dir, and gives the path of the PDF it made.
func (t Tools) office(ctx context.Context, path string, kind Office, dir string) (string, error) {
	profile, out, tmp := filepath.Join(dir, "profile"), filepath.Join(dir, "out"), filepath.Join(dir, "tmp")
	for _, d := range []string{dir, profile, filepath.Join(profile, "user"), out, tmp} {
		if err := os.Mkdir(d, 0o700); err != nil {
			return "", err
		}
	}
	settings := filepath.Join(profile, "user", "registrymodifications.xcu")
	if err := os.WriteFile(settings, []byte(profileSettings), 0o600); err != nil {
		return "", err
	}
	if t.Credential != nil {
		for _, p := range []string{dir, profile, filepath.Join(profile, "user"), out, tmp, settings} {
			if err := os.Chown(p, int(t.Credential.Uid), int(t.Credential.Gid)); err != nil {
				return "", err
			}
		}
	}
	ctx, cancel := context.WithTimeout(ctx, t.Office.Timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, t.Office.Program, "--headless", "--invisible", "--norestore", "--nologo", "--nodefault",
		"--nolockcheck", "--nofirststartwizard", "-env:UserInstallation=file://"+profile,
		"--infilter="+kind.filter(), "--convert-to", "pdf", "--outdir", out, path)
	cmd.Dir = dir
	cmd.Env = []string{"HOME=" + dir, "TMPDIR=" + tmp, "LC_ALL=C.UTF-8", "SAL_USE_VCLPLUGIN=svp", "PATH=/usr/bin"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Chroot: t.Office.Root}
	if t.Credential != nil {
		cmd.SysProcAttr.Credential = t.Credential
	}
	// soffice.bin is a child of oosplash: the whole session goes, at the
	// end of the time as at the end of the conversion.
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 5 * time.Second
	// What it says, of the document, is not kept.
	cmd.Stdout, cmd.Stderr = nil, nil
	err := cmd.Run()
	if cmd.Process != nil {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	sweep()
	if ctx.Err() != nil {
		return "", fail(reasonInvalid, "LibreOffice: no answer in %v", t.Office.Timeout)
	}
	if err != nil {
		return "", fail(reasonInvalid, "LibreOffice: %v", err)
	}
	// Its name is that of the document, the PDF alone in the folder, an
	// ordinary file: LibreOffice may say it converted and write nothing, for
	// a document it could not open.
	pdf := filepath.Join(out, filepath.Base(path)+".pdf")
	if ext := filepath.Ext(path); ext != "" {
		pdf = filepath.Join(out, filepath.Base(path[:len(path)-len(ext)])+".pdf")
	}
	entries, err := os.ReadDir(out)
	if err != nil || len(entries) != 1 || filepath.Join(out, entries[0].Name()) != pdf {
		return "", fail(reasonInvalid, "LibreOffice made no PDF")
	}
	info, err := os.Lstat(pdf)
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		return "", fail(reasonInvalid, "LibreOffice made no PDF")
	}
	return pdf, nil
}

// sweep, in the VM, where this program is the init and runs nothing else
// while it converts, kills what the conversion left, even a process that
// left its session, and waits for it: the next document does not meet it.
func sweep() {
	if os.Getpid() != 1 {
		return
	}
	_ = syscall.Kill(-1, syscall.SIGKILL)
	for {
		if _, err := syscall.Wait4(-1, nil, 0, nil); errors.Is(err, syscall.ECHILD) || (err != nil && !errors.Is(err, syscall.EINTR)) {
			return
		}
	}
}
