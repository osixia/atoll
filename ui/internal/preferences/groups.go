package preferences

import (
	"errors"
	"slices"
	"strconv"
	"strings"

	"github.com/osixia/atoll/contracts/policy"
)

// CreateGroup makes an archipelago of the person, under the first number no
// islet is in, and saves its name, behaviour and members together,
// appending it to the current display order. Reusing a number must not
// resurrect an empty archipelago's old settings or position.
func (s *Store) CreateGroup(name string, ids, catalog []string, orderedGroups []string) (string, error) {
	name = strings.TrimSpace(name)
	if name != "" && !validGroupName(name) {
		return "", errors.New("Le nom d’un archipel tient en 32 caractères.")
	}
	if len(ids) == 0 || len(ids) >= len(catalog) {
		return "", errors.New("Choisissez au moins un îlot et gardez-en un dans un autre archipel.")
	}
	for i, id := range ids {
		if !slices.Contains(catalog, id) || slices.Contains(ids[:i], id) {
			return "", errors.New("Choix d’îlots invalide.")
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	groupOf := func(id string) string {
		if g, ok := s.values.EnvironmentGroups[id]; ok {
			return g
		}
		return policy.DefaultArchipelago
	}
	used := map[string]bool{}
	for _, id := range catalog {
		used[groupOf(id)] = true
	}
	if len(used) >= policy.MaxArchipelagos {
		return "", errors.New("Il y a déjà trop d’archipels.")
	}
	n := 1
	for used[strconv.Itoa(n)] {
		n++
	}
	group := strconv.Itoa(n)
	if s.values.GroupNames == nil {
		s.values.GroupNames = map[string]string{}
	}
	delete(s.values.GroupNames, group)
	if name != "" {
		s.values.GroupNames[group] = name
	}
	if s.values.GroupReleases == nil {
		s.values.GroupReleases = map[string]string{}
	}
	s.values.GroupReleases[group] = "standby"
	if s.values.EnvironmentGroups == nil {
		s.values.EnvironmentGroups = map[string]string{}
	}
	for _, id := range ids {
		s.values.EnvironmentGroups[id] = group
	}
	active := map[string]bool{}
	var all []string
	for _, id := range catalog {
		if g := groupOf(id); !active[g] {
			active[g] = true
			all = append(all, g)
		}
	}
	order := []string{}
	for _, g := range append(slices.Clone(orderedGroups), all...) {
		if g != group && active[g] && !slices.Contains(order, g) {
			order = append(order, g)
		}
	}
	s.values.HomeOrder.Groups = append(order, group)
	if err := s.save(); err != nil {
		return group, errors.New("L’archipel est créé mais n’a pas pu être enregistré.")
	}
	return group, nil
}
