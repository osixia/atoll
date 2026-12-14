package preferences

import "errors"

// AskDevices tells whether a device that appears waits for the person's
// choice rather than going by itself to an islet (ARCHITECTURE.md 10.4).
func (s *Store) AskDevices() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.values.AskDevices
}

func (s *Store) SetAskDevices(on bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.values.AskDevices = on
	s.choose(ChosenAskDevices)
	if err := s.save(); err != nil {
		return errors.New("Le réglage est modifié mais n’a pas pu être enregistré.")
	}
	return nil
}
