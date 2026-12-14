package preferences

import "errors"

// HomeCards is the look of the cards of the home page: CardsAtoll, the islet
// of each environment under its sky, drawn and moving, the default;
// CardsSober, no decor.
type HomeCards string

const (
	CardsAtoll HomeCards = "atoll"
	CardsSober HomeCards = "sober"
)

func (s *Store) HomeCards() HomeCards {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.values.HomeCards == CardsSober {
		return CardsSober
	}
	return CardsAtoll
}

func (s *Store) SetHomeCards(cards HomeCards) error {
	if cards != CardsAtoll && cards != CardsSober {
		return errors.New("Apparence des cartes inconnue.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.values.HomeCards = cards
	s.choose(ChosenHomeCards)
	if err := s.save(); err != nil {
		return errors.New("L’affichage est modifié mais n’a pas pu être enregistré.")
	}
	return nil
}
