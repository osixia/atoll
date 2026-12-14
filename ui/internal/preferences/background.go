package preferences

import (
	"errors"
	"slices"
)

// Background tells the picture behind the waves of the pages and the veils,
// and on the background of the screens (package background): its version,
// changed each time it is chosen, so that the pages ask it again; 0 for none.
func (s *Store) Background() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.values.Background
}

func (s *Store) SetBackground(version int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.values.Background = version
	s.choose(ChosenBackground)
	if err := s.save(); err != nil {
		return errors.New("Le fond est modifié mais n’a pas pu être enregistré.")
	}
	return nil
}

// ForgetBackground forgets the picture the person chose: that of the
// organisation shows again.
func (s *Store) ForgetBackground() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.values.Background = 0
	s.values.Chosen = slices.DeleteFunc(s.values.Chosen, func(k string) bool { return k == ChosenBackground })
	if err := s.save(); err != nil {
		return errors.New("Le fond est modifié mais n’a pas pu être enregistré.")
	}
	return nil
}
