package preferences

import "errors"

// Waves is how the waves drawn behind the interface show: in the bar, the
// pages, the veil, the creation tool, the background of the screens and the
// banner of the captive portal. Still, they no longer drift; hidden, they
// are not drawn at all.
type Waves struct {
	Still  bool `json:"still"`
	Hidden bool `json:"hidden"`
}

func (s *Store) Waves() Waves {
	s.mu.Lock()
	defer s.mu.Unlock()
	return Waves{Still: s.values.WavesStill, Hidden: s.values.WavesHidden}
}

func (s *Store) SetWaves(w Waves) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	// Each option the person's once she changes it.
	if w.Still != s.values.WavesStill {
		s.choose(ChosenWavesStill)
	}
	if w.Hidden != s.values.WavesHidden {
		s.choose(ChosenWavesHidden)
	}
	s.values.WavesStill, s.values.WavesHidden = w.Still, w.Hidden
	if err := s.save(); err != nil {
		return errors.New("L’affichage est modifié mais n’a pas pu être enregistré.")
	}
	return nil
}
