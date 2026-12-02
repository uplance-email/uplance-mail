package davcore

// The JSON API of davcore: what the web app calls in WebAssembly
// (cmd/davcore-wasm) to read and edit sealed contacts and calendars after it
// decrypted them, with the same code the server runs for plaintext ones.
//
// Every function takes one JSON object and answers one:
//
//	{"ok": true, "result": {...}}
//	{"ok": false, "error": {"code": "...", "message": "...", "fields": {...}}}
//
// Texts (vCard, iCalendar) are JSON strings. "now" (RFC 3339, optional)
// stands for the current time in what gets written (REV, DTSTAMP,
// LAST-MODIFIED); "uid" (optional) for a new UID. Both exist so that the
// golden files (testdata/golden) are reproducible; the web app leaves them
// out.
//
//	version         {}                                         → {api}
//	parseVCard      {data}                                     → {cards: [{uid, fullName, search, emails, summary}]}
//	buildVCard      {data?, uid?, fields?, photo?, removePhoto?, now?}
//	                                                           → {uid, data, summary}
//	mergeVCards     {cards: [keep, ...others], now?}           → {data, summary}
//	splitVCards     {data}                                     → {cards: [{uid, data, fullName, emails, summary}], skipped}
//	joinVCards      {objects: [data...]}                       → {data}
//	validateICal    {data, components?}                        → {component, uid, title}
//	expandEvents    {objects: [{id, calendarId, uid, etag, data}], start, end, tz, me}
//	                                                           → {items, truncated, incomplete}
//	createEvent     {input, uid?, now?}                        → {uid, data, title}
//	updateEvent     {data, input, me, calendarId, now?}        → {data, title}
//	deleteInstance  {data, recurrenceId, tz, now?}             → {data} or {deleteAll: true}
//	splitICS        {data, components?}                        → {objects: [{uid, name, component, title, data}], errors, moreErrors, skipped}
//	joinICS         {displayName, objects: [data...]}          → {data}
//
// The summary that buildVCard, mergeVCards and splitVCards answer is the one
// to seal next to the card (SealedSummaryOf: within MaxSummaryBytes);
// parseVCard's is the whole SummaryOf.
//
// fields is davcore.Fields, summary davcore.Summary, input
// davcore.EventInput, items []davcore.Occurrence: the JSON the old API
// (/api/contacts, /api/calendar) answers, so the pages keep their types.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/emersion/go-ical"
	"github.com/emersion/go-vcard"
)

// APIVersion changes when a function's input or answer changes shape.
const APIVersion = 1

// Error is a failed call.
type Error struct {
	Code    string            `json:"code"`
	Message string            `json:"message"`
	Fields  map[string]string `json:"fields,omitempty"`
}

func (e *Error) Error() string { return e.Code + ": " + e.Message }

type answer struct {
	OK     bool   `json:"ok"`
	Result any    `json:"result,omitempty"`
	Error  *Error `json:"error,omitempty"`
}

var functions = map[string]func(in []byte) (any, error){
	"version":        func([]byte) (any, error) { return map[string]int{"api": APIVersion}, nil },
	"parseVCard":     callParseVCard,
	"buildVCard":     callBuildVCard,
	"mergeVCards":    callMergeVCards,
	"splitVCards":    callSplitVCards,
	"joinVCards":     callJoinVCards,
	"validateICal":   callValidateICal,
	"expandEvents":   callExpandEvents,
	"createEvent":    callCreateEvent,
	"updateEvent":    callUpdateEvent,
	"deleteInstance": callDeleteInstance,
	"splitICS":       callSplitICS,
	"joinICS":        callJoinICS,
}

// Functions lists the names Call knows, sorted.
func Functions() []string {
	out := make([]string, 0, len(functions))
	for k := range functions {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Call runs the function name with the JSON input in and returns its JSON
// answer. It never panics: hostile data becomes an "internal" error.
func Call(name string, in []byte) (out []byte) {
	defer func() {
		if r := recover(); r != nil {
			out = encodeAnswer(answer{Error: &Error{Code: "internal", Message: fmt.Sprint(r)}})
		}
	}()
	fn, ok := functions[name]
	if !ok {
		return encodeAnswer(answer{Error: &Error{Code: "unknown_function", Message: "No function " + name}})
	}
	res, err := fn(in)
	if err != nil {
		return encodeAnswer(answer{Error: apiError(err)})
	}
	return encodeAnswer(answer{OK: true, Result: res})
}

func encodeAnswer(a answer) []byte {
	b, err := json.Marshal(a)
	if err != nil {
		b, _ = json.Marshal(answer{Error: &Error{Code: "internal", Message: err.Error()}})
	}
	return b
}

// apiError names an error the way the server's JSON API does.
func apiError(err error) *Error {
	var e *Error
	var fe FieldErrors
	switch {
	case errors.As(err, &e):
		return e
	case errors.As(err, &fe):
		return &Error{Code: "invalid", Message: "Check the highlighted fields", Fields: fe}
	case errors.Is(err, ErrBadZone):
		return &Error{Code: "invalid_tz", Message: "Unknown time zone"}
	case errors.Is(err, ErrBadRange):
		return &Error{Code: "invalid_range", Message: "start and end must be dates or times, start before end"}
	case errors.Is(err, ErrRangeTooLong):
		return &Error{Code: "invalid_range", Message: "The range is too long"}
	case errors.Is(err, ErrBadRecurrence):
		return &Error{Code: "invalid_recurrence", Message: "Invalid recurrenceId"}
	case errors.Is(err, ErrInvitation):
		return &Error{Code: "invitation", Message: "Invitations from others can only be deleted here"}
	case errors.Is(err, ErrComponent):
		return &Error{Code: "unsupported_component", Message: "This calendar does not accept this kind of entry"}
	case errors.Is(err, ErrImportTooMany):
		return &Error{Code: "too_many_events", Message: fmt.Sprintf("The file has more than %d events; split it into smaller files", MaxCalImportEvents)}
	case errors.Is(err, ErrInvalidData):
		return &Error{Code: "invalid_data", Message: err.Error()}
	}
	return &Error{Code: "internal", Message: err.Error()}
}

func decode(in []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(in))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return &Error{Code: "invalid_json", Message: err.Error()}
	}
	return nil
}

// nowOr reads an optional "now".
func nowOr(s string) (time.Time, error) {
	if s == "" {
		return time.Now().UTC(), nil
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return t, &Error{Code: "invalid_now", Message: "now must be an RFC 3339 time"}
	}
	return t.UTC(), nil
}

// ---------------------------------------------------------------- vCards

type cardOut struct {
	UID      string  `json:"uid"`
	Data     string  `json:"data,omitempty"`
	FullName string  `json:"fullName"`
	Search   string  `json:"search,omitempty"`
	Emails   []Email `json:"emails"`
	Summary  Summary `json:"summary"`
}

func describeCard(c vcard.Card) cardOut {
	out := cardOut{UID: strings.TrimSpace(c.Value(vcard.FieldUID)), Emails: []Email{}, Summary: SummaryOf(c)}
	if info, err := CardInfoOf(out.UID+".vcf", c); err == nil {
		out.UID, out.FullName, out.Search, out.Emails = info.UID, info.FullName, info.Search, info.Emails
	} else {
		out.FullName = LimitStr(CardName(c), MaxNameLen)
	}
	return out
}

func callParseVCard(in []byte) (any, error) {
	var a struct {
		Data string `json:"data"`
	}
	if err := decode(in, &a); err != nil {
		return nil, err
	}
	cards, err := DecodeVCards([]byte(a.Data))
	if err != nil && len(cards) == 0 {
		return nil, err
	}
	out := make([]cardOut, 0, len(cards))
	for _, c := range cards {
		out = append(out, describeCard(c))
	}
	return map[string]any{"cards": out}, nil
}

func oneCard(data string) (vcard.Card, error) {
	cards, err := DecodeVCards([]byte(data))
	if err != nil {
		return nil, err
	}
	if len(cards) != 1 {
		return nil, fmt.Errorf("%w: expected exactly one vCard", ErrInvalidData)
	}
	return cards[0], nil
}

func callBuildVCard(in []byte) (any, error) {
	var a struct {
		Data        string  `json:"data"`
		UID         string  `json:"uid"`
		Fields      *Fields `json:"fields"`
		Photo       string  `json:"photo"`
		RemovePhoto bool    `json:"removePhoto"`
		Now         string  `json:"now"`
	}
	if err := decode(in, &a); err != nil {
		return nil, err
	}
	now, err := nowOr(a.Now)
	if err != nil {
		return nil, err
	}
	if a.Fields != nil {
		if err := a.Fields.Validate(); err != nil {
			return nil, err
		}
	}
	var img []byte
	var ct string
	if a.Photo != "" {
		if img, ct, err = CheckPhoto(a.Photo); err != nil {
			return nil, err
		}
	}
	var c vcard.Card
	if a.Data != "" {
		if c, err = oneCard(a.Data); err != nil {
			return nil, err
		}
	} else {
		uid := strings.TrimSpace(a.UID)
		if uid == "" {
			uid = NewUID()
		}
		c = NewCard(uid)
		if a.Fields == nil {
			return nil, FieldErrors{"fullName": "Enter a name or an email address."}
		}
	}
	if a.Fields != nil {
		ApplyFields(c, *a.Fields, now)
	} else {
		c.SetRevision(now)
	}
	switch {
	case img != nil:
		SetPhoto(c, img, ct)
	case a.RemovePhoto:
		SetPhoto(c, nil, "")
	}
	data, err := EncodeCard(c)
	if err != nil {
		return nil, err
	}
	return map[string]any{"uid": strings.TrimSpace(c.Value(vcard.FieldUID)), "data": string(data), "summary": SealedSummaryOf(c)}, nil
}

func callMergeVCards(in []byte) (any, error) {
	var a struct {
		Cards []string `json:"cards"`
		Now   string   `json:"now"`
	}
	if err := decode(in, &a); err != nil {
		return nil, err
	}
	now, err := nowOr(a.Now)
	if err != nil {
		return nil, err
	}
	if len(a.Cards) < 2 || len(a.Cards) > 20 {
		return nil, &Error{Code: "invalid_ids", Message: "Choose 2 to 20 contacts to merge"}
	}
	var cards []vcard.Card
	for _, d := range a.Cards {
		c, err := oneCard(d)
		if err != nil {
			return nil, err
		}
		cards = append(cards, c)
	}
	if err := Merge(cards[0], cards[1:], now); err != nil {
		return nil, err
	}
	data, err := EncodeCard(cards[0])
	if err != nil {
		return nil, err
	}
	return map[string]any{"data": string(data), "summary": SealedSummaryOf(cards[0])}, nil
}

func callSplitVCards(in []byte) (any, error) {
	var a struct {
		Data string `json:"data"`
	}
	if err := decode(in, &a); err != nil {
		return nil, err
	}
	if len(a.Data) > MaxVCardImportBytes {
		return nil, fmt.Errorf("%w: the file is larger than %d MiB", ErrInvalidData, MaxVCardImportBytes>>20)
	}
	cards, err := DecodeVCards([]byte(a.Data))
	if err != nil && len(cards) == 0 {
		return nil, err
	}
	out := []cardOut{}
	skipped := 0
	for _, c := range cards {
		if _, err := PrepareImport(c); err != nil {
			skipped++
			continue
		}
		data, err := EncodeCard(c)
		if err != nil {
			skipped++
			continue
		}
		d := describeCard(c)
		d.Data, d.Search, d.Summary = string(data), "", SealedSummaryOf(c)
		out = append(out, d)
	}
	return map[string]any{"cards": out, "skipped": skipped}, nil
}

func callJoinVCards(in []byte) (any, error) {
	var a struct {
		Objects []string `json:"objects"`
	}
	if err := decode(in, &a); err != nil {
		return nil, err
	}
	objs := make([][]byte, len(a.Objects))
	for i, o := range a.Objects {
		objs[i] = []byte(o)
	}
	return map[string]any{"data": string(JoinVCards(objs))}, nil
}

// ---------------------------------------------------------------- iCalendar

// title is the summary of the object's first component of type comp.
func title(cal *ical.Calendar, comp string) string {
	for _, c := range cal.Children {
		if c.Name == comp {
			s, _ := c.Props.Text(ical.PropSummary)
			return LimitStr(s, MaxNameLen)
		}
	}
	return ""
}

func callValidateICal(in []byte) (any, error) {
	var a struct {
		Data       string   `json:"data"`
		Components []string `json:"components"`
	}
	if err := decode(in, &a); err != nil {
		return nil, err
	}
	comp, uid, cal, err := ParseICal([]byte(a.Data), a.Components)
	if err != nil {
		return nil, err
	}
	return map[string]any{"component": comp, "uid": uid, "title": title(cal, comp)}, nil
}

func callExpandEvents(in []byte) (any, error) {
	var a struct {
		Objects []struct {
			ObjectRef
			Data string `json:"data"`
		} `json:"objects"`
		Start string `json:"start"`
		End   string `json:"end"`
		TZ    string `json:"tz"`
		Me    string `json:"me"`
	}
	if err := decode(in, &a); err != nil {
		return nil, err
	}
	loc, err := ZoneParam(a.TZ)
	if err != nil {
		return nil, err
	}
	from, to, err := ParseRange(a.Start, a.End, loc)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(MaxRecurTime)
	items := []Occurrence{}
	incomplete := []int64{}
	for _, o := range a.Objects {
		cal, err := DecodeCal([]byte(o.Data))
		if err != nil {
			continue
		}
		walk := NewRecurBudget(deadline)
		items = append(items, Occurrences(o.ObjectRef, cal, from, to, loc, walk, a.Me)...)
		if walk.Cut {
			incomplete = append(incomplete, o.ID)
		}
	}
	SortOccurrences(items)
	return map[string]any{"items": items, "truncated": len(incomplete) > 0, "incomplete": incomplete}, nil
}

func callCreateEvent(in []byte) (any, error) {
	var a struct {
		Input EventInput `json:"input"`
		UID   string     `json:"uid"`
		Now   string     `json:"now"`
	}
	if err := decode(in, &a); err != nil {
		return nil, err
	}
	now, err := nowOr(a.Now)
	if err != nil {
		return nil, err
	}
	p, err := a.Input.Validate()
	if err != nil {
		return nil, err
	}
	uid := strings.TrimSpace(a.UID)
	if uid == "" {
		uid = NewUID()
	}
	cal := NewEvent(uid, p, now)
	data, err := EncodeCal(cal)
	if err != nil {
		return nil, err
	}
	return map[string]any{"uid": uid, "data": string(data), "title": title(cal, ical.CompEvent)}, nil
}

func callUpdateEvent(in []byte) (any, error) {
	var a struct {
		Data       string     `json:"data"`
		Input      EventInput `json:"input"`
		Me         string     `json:"me"`
		CalendarID int64      `json:"calendarId"`
		Now        string     `json:"now"`
	}
	if err := decode(in, &a); err != nil {
		return nil, err
	}
	now, err := nowOr(a.Now)
	if err != nil {
		return nil, err
	}
	p, err := a.Input.Validate()
	if err != nil {
		return nil, err
	}
	cal, err := DecodeCal([]byte(a.Data))
	if err != nil {
		return nil, err
	}
	if err := UpdateEvent(cal, p, a.Me, a.CalendarID, now); err != nil {
		return nil, err
	}
	data, err := EncodeCal(cal)
	if err != nil {
		return nil, err
	}
	return map[string]any{"data": string(data), "title": title(cal, ical.CompEvent)}, nil
}

func callDeleteInstance(in []byte) (any, error) {
	var a struct {
		Data         string `json:"data"`
		RecurrenceID string `json:"recurrenceId"`
		TZ           string `json:"tz"`
		Now          string `json:"now"`
	}
	if err := decode(in, &a); err != nil {
		return nil, err
	}
	now, err := nowOr(a.Now)
	if err != nil {
		return nil, err
	}
	cal, err := DecodeCal([]byte(a.Data))
	if err != nil {
		return nil, err
	}
	if !IsSeries(cal) || a.RecurrenceID == "" {
		return map[string]any{"deleteAll": true}, nil
	}
	loc, err := ZoneParam(a.TZ)
	if err != nil {
		return nil, err
	}
	if err := DeleteInstance(cal, a.RecurrenceID, loc, now); err != nil {
		return nil, err
	}
	data, err := EncodeCal(cal)
	if err != nil {
		return nil, err
	}
	return map[string]any{"data": string(data)}, nil
}

type icsObject struct {
	UID       string `json:"uid"`
	Name      string `json:"name"`
	Component string `json:"component"`
	Title     string `json:"title"`
	Data      string `json:"data"`
}

func callSplitICS(in []byte) (any, error) {
	var a struct {
		Data       string   `json:"data"`
		Components []string `json:"components"`
	}
	if err := decode(in, &a); err != nil {
		return nil, err
	}
	if len(a.Data) > MaxCalImportBytes {
		return nil, &Error{Code: "too_large", Message: fmt.Sprintf("The file is larger than %d MB", MaxCalImportBytes>>20)}
	}
	res := ImportResult{Errors: []ImportError{}}
	groups, zones, err := ReadICS([]byte(a.Data), &res)
	if err != nil {
		if errors.Is(err, ErrInvalidData) {
			return nil, &Error{Code: "invalid_ical", Message: "The file is not a valid iCalendar (.ics) file"}
		}
		return nil, err
	}
	objs := []icsObject{}
	for _, g := range groups {
		t := g.Title()
		if code, reason := CheckImported(g.Comps); code != "" {
			res.Fail(g.UID, t, code, reason)
			continue
		}
		data, err := GroupData(g, zones)
		if err != nil {
			res.Fail(g.UID, t, "invalid", "The event is not valid iCalendar.")
			continue
		}
		comp, uid, _, err := ParseICal(data, a.Components)
		switch {
		case errors.Is(err, ErrComponent):
			res.Fail(g.UID, t, "unsupported_component", "This calendar does not accept this kind of entry.")
			continue
		case err != nil:
			res.Fail(g.UID, t, "invalid", "The event is not valid iCalendar.")
			continue
		}
		objs = append(objs, icsObject{UID: uid, Name: ICSObjectName(uid), Component: comp, Title: LimitStr(t, MaxNameLen), Data: string(data)})
	}
	return map[string]any{"objects": objs, "errors": res.Errors, "moreErrors": res.MoreErrors, "skipped": res.Skipped}, nil
}

func callJoinICS(in []byte) (any, error) {
	var a struct {
		DisplayName string   `json:"displayName"`
		Objects     []string `json:"objects"`
	}
	if err := decode(in, &a); err != nil {
		return nil, err
	}
	objs := make([][]byte, len(a.Objects))
	for i, o := range a.Objects {
		objs[i] = []byte(o)
	}
	var b bytes.Buffer
	if err := JoinICS(&b, a.DisplayName, objs); err != nil {
		return nil, err
	}
	return map[string]any{"data": b.String()}, nil
}
