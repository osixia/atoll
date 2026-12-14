package logind

import (
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
)

func TestRemoved(t *testing.T) {
	good := &dbus.Signal{Sender: ":1.5", Path: path, Name: manager + ".SessionRemoved", Body: []any{"3", dbus.ObjectPath("/org/freedesktop/login1/session/_33")}}
	if s, ok := Removed(good, ":1.5"); !ok || s != "/org/freedesktop/login1/session/_33" {
		t.Fatalf("removal not seen: %v %v", s, ok)
	}
	for name, s := range map[string]*dbus.Signal{
		"other sender": {Sender: ":1.9", Path: path, Name: good.Name, Body: good.Body},
		"other path":   {Sender: ":1.5", Path: "/elsewhere", Name: good.Name, Body: good.Body},
		"other member": {Sender: ":1.5", Path: path, Name: manager + ".SessionNew", Body: good.Body},
		"short body":   {Sender: ":1.5", Path: path, Name: good.Name, Body: []any{"3"}},
		"wrong types":  {Sender: ":1.5", Path: path, Name: good.Name, Body: []any{3, "/org/freedesktop/login1/session/_33"}},
		"bad path":     {Sender: ":1.5", Path: path, Name: good.Name, Body: []any{"3", dbus.ObjectPath("not a path")}},
	} {
		if _, ok := Removed(s, ":1.5"); ok {
			t.Errorf("%s accepted", name)
		}
	}
	if _, ok := Removed(good, ""); ok {
		t.Error("accepted without a known owner")
	}
}

func TestOwnedBy(t *testing.T) {
	if !ownedBy(dbus.MakeVariant([]any{uint32(1000), dbus.ObjectPath("/org/freedesktop/login1/user/_1000")}), 1000) {
		t.Error("own session refused")
	}
	for _, v := range []dbus.Variant{
		dbus.MakeVariant([]any{uint32(1001), dbus.ObjectPath("/org/freedesktop/login1/user/_1001")}),
		dbus.MakeVariant([]any{int32(1000), dbus.ObjectPath("/x")}),
		dbus.MakeVariant("1000"),
		dbus.MakeVariant([]any{uint32(1000)}),
	} {
		if ownedBy(v, 1000) {
			t.Errorf("accepted %v", v)
		}
	}
}

func TestLeave(t *testing.T) {
	s := &Sessions{open: map[dbus.ObjectPath]bool{"/a": true, "/b": true}, left: map[dbus.ObjectPath]time.Time{}}
	now := time.Unix(1000, 0)
	if s.leave("/c", now) {
		t.Fatal("unknown session left")
	}
	if s.leave("/a", now) {
		t.Fatal("last while /b counts")
	}
	if !s.leave("/b", now.Add(10*time.Second)) || s.Known() {
		t.Fatal("last session left still counts")
	}
	// Not removed by logind within leaveWithin: counted again, one by one.
	if first, next := s.expire(now.Add(leaveWithin - time.Second)); first || !next.Equal(now.Add(leaveWithin)) {
		t.Fatalf("expired early: %v %v", first, next)
	}
	if first, next := s.expire(now.Add(leaveWithin)); !first || !next.Equal(now.Add(10*time.Second+leaveWithin)) || !s.open["/a"] || s.open["/b"] {
		t.Fatalf("first expiry: %v %v %v", first, next, s.open)
	}
	if first, next := s.expire(now.Add(time.Hour)); first || !next.IsZero() || !s.open["/b"] || len(s.left) != 0 {
		t.Fatalf("second expiry: %v %v %v", first, next, s.open)
	}
}

// A session removed by logind ends the Osixia Atoll session once none
// counts, left before or not; an unknown one ends nothing.
func TestRemovedSession(t *testing.T) {
	s := &Sessions{open: map[dbus.ObjectPath]bool{"/a": true, "/b": true}, left: map[dbus.ObjectPath]time.Time{}}
	if last, over := s.removed("/c"); last || over {
		t.Fatal("unknown session ended something")
	}
	if last, over := s.removed("/a"); last || over {
		t.Fatal("over while /b counts")
	}
	s.leave("/b", time.Unix(1000, 0))
	if last, over := s.removed("/b"); last || !over || len(s.left) != 0 {
		t.Fatalf("left session removed: last %v, over %v", last, over)
	}
	s.open["/d"] = true
	if last, over := s.removed("/d"); !last || !over {
		t.Fatalf("last session removed: last %v, over %v", last, over)
	}
}
