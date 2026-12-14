# « Envoyer vers… » in Files (Nautilus): the only Python of Osixia Atoll, by the
# exception of AGENTS.md (ARCHITECTURE.md 11.7). It adds the entry and runs the
# Go command with the chosen paths, without a shell; the guest service does
# the rest. Nothing else belongs here.
import gi

gi.require_version("Nautilus", "4.0")
from gi.repository import GObject, Gio, GLib, Nautilus

COMMAND = "/usr/local/bin/osixia-atoll-guest-agent"


class OsixiaAtollSend(GObject.GObject, Nautilus.MenuProvider):
    def get_file_items(self, files):
        # Visibility is decided by the Go service; no transfer rules here.
        try:
            Gio.Subprocess.new([COMMAND, "can-send"], Gio.SubprocessFlags.NONE).wait_check(None)
        except GLib.Error:
            return []
        paths = [f.get_location().get_path() for f in files]
        if not paths or None in paths:
            return []
        item = Nautilus.MenuItem(name="OsixiaAtollSend::send", label="Envoyer vers…")
        item.connect("activate", lambda _item: Gio.Subprocess.new([COMMAND, "send", *paths], Gio.SubprocessFlags.NONE))
        return [item]
