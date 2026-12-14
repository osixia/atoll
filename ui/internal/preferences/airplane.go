package preferences

import "errors"

// Airplane is the airplane mode: on, it turned the Wi-Fi and the Bluetooth
// off, and remembers which were on, to turn them on again when it ends. It
// lasts after a restart of the computer.
type Airplane struct {
	On        bool `json:"on"`
	WiFi      bool `json:"wifi,omitempty"`
	Bluetooth bool `json:"bluetooth,omitempty"`
}

func (s *Store) Airplane() Airplane {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.values.Airplane
}

func (s *Store) SetAirplane(a Airplane) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.values.Airplane = a
	if err := s.save(); err != nil {
		return errors.New("Le mode avion est changé mais n’a pas pu être enregistré.")
	}
	return nil
}
