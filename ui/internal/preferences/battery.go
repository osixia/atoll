package preferences

import "errors"

func (s *Store) BatteryPercentage() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.values.BatteryPercentage
}

func (s *Store) SetBatteryPercentage(on bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.values.BatteryPercentage = on
	s.choose(ChosenBatteryPercentage)
	if err := s.save(); err != nil {
		return errors.New("L’affichage est modifié mais n’a pas pu être enregistré.")
	}
	return nil
}
