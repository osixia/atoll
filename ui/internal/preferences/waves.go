package preferences

import "errors"

// Waves is how the waves drawn behind the interface show: in the bar, the
// pages, the veil, the creation tool and the background of the screens. Still,
// they no longer drift; hidden, they are not drawn at all. The lights in the
// corners, behind them, are hidden apart.
type Waves struct {
	Still        bool `json:"still"`
	Hidden       bool `json:"hidden"`
	LightsHidden bool `json:"lightsHidden"`
}

func (s *Store) Waves() Waves {
	s.mu.Lock()
	defer s.mu.Unlock()
	return Waves{Still: s.values.WavesStill, Hidden: s.values.WavesHidden, LightsHidden: s.values.LightsHidden}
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
	if w.LightsHidden != s.values.LightsHidden {
		s.choose(ChosenLightsHidden)
	}
	s.values.WavesStill, s.values.WavesHidden, s.values.LightsHidden = w.Still, w.Hidden, w.LightsHidden
	if err := s.save(); err != nil {
		return errors.New("L’affichage est modifié mais n’a pas pu être enregistré.")
	}
	return nil
}
