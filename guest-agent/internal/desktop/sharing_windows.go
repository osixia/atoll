package desktop

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"

	"golang.org/x/sys/windows"
)

// SetSharing updates only the active person's shortcuts, using their rights.
// The SYSTEM service never writes into a user-controlled folder as SYSTEM.
func SetSharing(available bool) error {
	session := windows.WTSGetActiveConsoleSessionId()
	if session == 0xFFFFFFFF {
		return nil
	}
	var primary windows.Token
	if err := windows.WTSQueryUserToken(session, &primary); err != nil {
		return err
	}
	defer primary.Close()
	home, err := primary.GetUserProfileDirectory()
	if err != nil {
		return err
	}
	var token windows.Token
	if err := windows.DuplicateTokenEx(primary, windows.TOKEN_IMPERSONATE|windows.TOKEN_QUERY, nil, windows.SecurityImpersonation, windows.TokenImpersonation, &token); err != nil {
		return err
	}
	defer token.Close()
	runtime.LockOSThread()
	if err := windows.SetThreadToken(nil, token); err != nil {
		runtime.UnlockOSThread()
		return err
	}
	defer func() {
		if windows.RevertToSelf() == nil {
			runtime.UnlockOSThread()
		}
	}()
	return setSharingForHome(home, available)
}

// SharingInSession is the logon helper, already running with user rights.
func SharingInSession(available bool) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	return setSharingForHome(home, available)
}

func setSharingForHome(home string, available bool) error {
	var template []byte
	if available {
		var err error
		template, err = os.ReadFile(filepath.Join(os.Getenv("ProgramFiles"), "OsixiaAtoll", "send.lnk"))
		if err != nil {
			return err
		}
		if len(template) > 64<<10 {
			return errors.New("shortcut too large")
		}
	}
	for _, rel := range []string{
		`AppData\Roaming\Microsoft\Windows\SendTo\Un autre îlot.lnk`,
		`AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Envoyer des fichiers.lnk`,
	} {
		path := filepath.Join(home, rel)
		if !available {
			if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
				return err
			}
		} else {
			if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
				return err
			}
			// Never follow or overwrite an existing user file/link.
			f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
			if os.IsExist(err) {
				continue
			}
			if err != nil {
				return err
			}
			_, writeErr := f.Write(template)
			closeErr := f.Close()
			if writeErr != nil {
				return writeErr
			}
			if closeErr != nil {
				return closeErr
			}
		}
	}
	return nil
}
