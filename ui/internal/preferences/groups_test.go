package preferences

import (
	"path/filepath"
	"slices"
	"testing"
)

func TestCreateGroupPersistsAndResetsReusedSlot(t *testing.T) {
	path := filepath.Join(t.TempDir(), "preferences.json")
	s := Load(path)
	catalog := []string{"debian", "ubuntu", "internet"}
	_ = s.SetGroupName("2", "Old name")
	_ = s.SetGroupRelease("2", "stop")
	_ = s.SetHomeOrder(HomeOrder{Groups: []string{"2", "1"}, Environments: []string{"ubuntu", "debian", "internet"}})
	g, err := s.CreateGroup(" Internet ", []string{"internet"}, catalog, []string{"1"})
	if err != nil || g != "2" {
		t.Fatalf("create: group %s, %v", g, err)
	}
	s = Load(path)
	if s.EnvironmentGroup("internet") != "2" || s.EnvironmentGroup("ubuntu") != "1" || s.GroupName("2") != "Internet" || s.GroupRelease("2") != "standby" {
		t.Fatal("group not fully saved")
	}
	if order := s.HomeOrder(); !slices.Equal(order.Groups, []string{"1", "2"}) || !slices.Equal(order.Environments, []string{"ubuntu", "debian", "internet"}) {
		t.Fatalf("new group revived its old position or changed card order: %+v", order)
	}
	if err := s.SetGroupRelease("2", "none"); err != nil {
		t.Fatal(err)
	}
	if got := Load(path).GroupRelease("2"); got != "none" {
		t.Fatalf("none not persisted: %s", got)
	}
	for _, ids := range [][]string{nil, catalog, {"unknown"}, {"ubuntu", "ubuntu"}} {
		if _, err := s.CreateGroup("bad", ids, catalog, s.HomeOrder().Groups); err == nil {
			t.Fatalf("invalid creation accepted: %v", ids)
		}
	}
	if s.EnvironmentGroup("ubuntu") != "1" || s.GroupName("3") != "Archipel 3" {
		t.Fatal("invalid creation partially changed preferences")
	}
	_ = s.SetEnvironmentGroup("internet", "1")
	g, err = s.CreateGroup("", []string{"ubuntu"}, catalog, []string{"1"})
	if err != nil || g != "2" || s.GroupName("2") != "Archipel 2" || s.GroupRelease("2") != "standby" {
		t.Fatal("reused slot retained old settings")
	}
}
