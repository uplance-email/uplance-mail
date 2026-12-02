package dav

import (
	"fmt"

	"github.com/emersion/go-ical"
	"github.com/emersion/go-vcard"

	"uplancemail/internal/dav/davcore"
)

// parseVCard validates the body of a vCard PUT and derives the stored fields.
func parseVCard(name string, data []byte) (*object, error) {
	cards, err := davcore.DecodeVCards(data)
	if err != nil {
		return nil, err
	}
	if len(cards) != 1 {
		return nil, fmt.Errorf("%w: expected exactly one vCard", errInvalidData)
	}
	if err := davcore.CheckCard(cards[0]); err != nil {
		return nil, err
	}
	return cardObject(name, cards[0], data)
}

// cardObject is the object a card stored as name becomes. The card stays in
// RAM with it: sealing turns it into the sealed summary.
func cardObject(name string, card vcard.Card, data []byte) (*object, error) {
	info, err := davcore.CardInfoOf(name, card)
	if err != nil {
		return nil, err
	}
	return &object{Name: name, UID: info.UID, Component: "VCARD", Data: data, FullName: info.FullName, Search: info.Search,
		Emails: info.Emails, card: card}, nil
}

// parseICal validates the body of an iCalendar PUT (RFC 4791 section 4.1:
// one component type, one UID, no METHOD) for a calendar that accepts comps.
func parseICal(name string, data []byte, comps []string) (*object, *ical.Calendar, error) {
	comp, uid, cal, err := davcore.ParseICal(data, comps)
	if err != nil {
		return nil, nil, err
	}
	o := &object{Name: name, UID: uid, Component: comp, Data: data}
	for _, c := range cal.Children {
		if c.Name == comp {
			if s, err := c.Props.Text(ical.PropSummary); err == nil {
				o.FullName = davcore.LimitStr(s, davcore.MaxNameLen)
			}
			break
		}
	}
	return o, cal, nil
}

// supportedComps are the component types a calendar may be created with.
var supportedComps = []string{"VEVENT", "VTODO", "VJOURNAL"}
