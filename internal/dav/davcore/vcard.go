package davcore

// vCards: decoding with go-vcard's gaps closed, the fields the web app
// edits, the limits a CardDAV PUT and an import share, groups (CATEGORIES)
// and the contact photo.

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/emersion/go-vcard"
)

// What is derived from a card and stored next to it in plaintext is bounded
// on its own: the storage limits only count the object's bytes, and a card's
// name is copied to each of its addresses (dav_emails).
const (
	MaxNameLen    = 255  // bytes of a contact's name or an event's summary
	MaxCardEmails = 100  // addresses of one card offered for autocomplete
	MaxSearchLen  = 4096 // bytes of the text a contact is found by
)

// Limits of the contact fields, in characters, for the JSON API and CardDAV
// PUT alike.
const (
	MaxContactText  = 1000  // a name, nickname, organization, title, address line
	MaxContactEmail = 254   // an email address (RFC 5321 path limit)
	MaxContactPhone = 100   // a phone number
	MaxContactURL   = 2000  // a URL
	MaxContactNote  = 10000 // the note
	MaxContactList  = 100   // emails, phones, addresses, URLs or groups of one contact

	MaxPhotoBytes = 256 << 10 // an embedded photo the web app sets
	// MaxVCardImportBytes bounds a .vcf file split for import (the server's
	// plaintext import takes as much).
	MaxVCardImportBytes = 20 << 20
)

// textProps are the single text properties of a vCard, whose semicolons
// RFC 2426 and RFC 6350 escape (in N, ADR and ORG they separate components).
var textProps = map[string]bool{"FN": true, "NICKNAME": true, "TITLE": true, "ROLE": true, "NOTE": true}

// DecodeVCards reads every vCard in data. The cards read before an error are
// returned with it.
func DecodeVCards(data []byte) ([]vcard.Card, error) {
	dec := vcard.NewDecoder(bytes.NewReader(data))
	var out []vcard.Card
	for {
		c, err := dec.Decode()
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return out, fmt.Errorf("%w: %v", ErrInvalidData, err)
		}
		// go-vcard unescapes \, \n and \, but not \; (see escapeSemicolons).
		for name, fs := range c {
			if textProps[strings.ToUpper(name)] {
				for _, f := range fs {
					f.Value = strings.ReplaceAll(f.Value, `\;`, ";")
				}
			}
		}
		out = append(out, c)
	}
}

// Email is an address of a card offered for recipient autocomplete.
type Email struct {
	Email string `json:"email"`
	Name  string `json:"name"`
}

// CardInfo is what the server derives from a card to store next to it (in
// plaintext only while the card is not sealed).
type CardInfo struct {
	UID      string  `json:"uid"`
	FullName string  `json:"fullName"`
	Search   string  `json:"search"`
	Emails   []Email `json:"emails"`
}

// CardInfoOf checks that card can be stored as the member name and derives
// its UID (the name without .vcf when the card has none), sort name, search
// text and addresses.
func CardInfoOf(name string, card vcard.Card) (*CardInfo, error) {
	if card.Get(vcard.FieldVersion) == nil {
		return nil, fmt.Errorf("%w: VERSION missing", ErrInvalidData)
	}
	if err := vcard.NewEncoder(io.Discard).Encode(card); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidData, err)
	}
	uid := strings.TrimSpace(card.Value(vcard.FieldUID))
	if uid == "" {
		uid = strings.TrimSuffix(name, ".vcf")
	}
	info := &CardInfo{UID: uid, FullName: LimitStr(CardName(card), MaxNameLen), Emails: []Email{}}
	search := []string{info.FullName, card.Value(vcard.FieldNickname), card.Value(vcard.FieldOrganization)}
	seen := map[string]bool{}
	for _, f := range card[vcard.FieldEmail] {
		e := strings.ToLower(strings.TrimSpace(f.Value))
		e = strings.TrimPrefix(e, "mailto:")
		if !strings.Contains(e, "@") || len(e) > 320 || seen[e] {
			continue
		}
		if len(info.Emails) >= MaxCardEmails {
			break
		}
		seen[e] = true
		info.Emails = append(info.Emails, Email{Email: e, Name: info.FullName})
		search = append(search, e)
	}
	for _, f := range card[vcard.FieldTelephone] {
		search = append(search, strings.TrimPrefix(f.Value, "tel:"))
	}
	search = append(search, CategoriesOf(card)...)
	info.Search = LimitStr(strings.ToLower(strings.Join(search, " ")), MaxSearchLen)
	return info, nil
}

// CardName is FN, else the structured name, else the organization, else the
// preferred email address.
func CardName(card vcard.Card) string {
	if fn := strings.TrimSpace(card.PreferredValue(vcard.FieldFormattedName)); fn != "" {
		return fn
	}
	if n := card.Name(); n != nil {
		if s := strings.TrimSpace(strings.Join(strings.Fields(n.GivenName+" "+n.AdditionalName+" "+n.FamilyName), " ")); s != "" {
			return s
		}
	}
	if org := strings.TrimSpace(strings.Split(card.Value(vcard.FieldOrganization), ";")[0]); org != "" {
		return org
	}
	if e := card.PreferredValue(vcard.FieldEmail); e != "" {
		return e
	}
	return ""
}

// ---------------------------------------------------------------- fields

// TypedValue is an email address or phone number with its TYPE.
type TypedValue struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

// Address is one ADR.
type Address struct {
	Type       string `json:"type"`
	Street     string `json:"street"`
	City       string `json:"city"`
	Region     string `json:"region"`
	PostalCode string `json:"postalCode"`
	Country    string `json:"country"`
}

// Fields are the parts of a vCard the web app edits.
type Fields struct {
	FullName   string       `json:"fullName"`
	GivenName  string       `json:"givenName"`
	FamilyName string       `json:"familyName"`
	Nickname   string       `json:"nickname"`
	Emails     []TypedValue `json:"emails"`
	Phones     []TypedValue `json:"phones"`
	Org        string       `json:"org"`
	Title      string       `json:"title"`
	Birthday   string       `json:"birthday"`
	Note       string       `json:"note"`
	Addresses  []Address    `json:"addresses"`
	URLs       []string     `json:"urls"`
	// Categories are the vCard CATEGORIES, shown as groups. nil on input
	// keeps the card's categories.
	Categories []string `json:"categories"`
}

// Summary is what the web app lists a contact by: its fields without the
// photo, and whether it has one. Sealed, it is dav_objects.enc_summary.
type Summary struct {
	Fields
	HasPhoto bool `json:"hasPhoto"`
}

// SummaryOf describes card for lists.
func SummaryOf(c vcard.Card) Summary {
	return Summary{Fields: FieldsOf(c), HasPhoto: c.Get(vcard.FieldPhoto) != nil}
}

// MaxSummaryBytes bounds the JSON of the summary that is sealed next to a
// card: every list of contacts reads it, so it stays small whatever the
// card holds (sealed, it is under the server's 8 KiB limit).
const MaxSummaryBytes = 6 << 10

// MarshalSummary is the JSON of a summary as it is sealed: without the
// HTML escaping of json.Marshal, which writes each '<', '>' and '&' as six
// bytes (a card full of them would grow sixfold in storage). The browser's
// JSON.stringify writes the same plain form.
func MarshalSummary(s Summary) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(s); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte{'\n'}), nil
}

// SealedSummaryOf is the summary sealed next to a card: SummaryOf within
// MaxSummaryBytes (of MarshalSummary). A card that would exceed it (a long
// note, very many addresses) loses its note in the summary, then long
// values are cut, then entries from its longest lists go; the card itself
// keeps everything.
func SealedSummaryOf(c vcard.Card) Summary {
	s := SummaryOf(c)
	fits := func() bool {
		b, err := MarshalSummary(s)
		return err == nil && len(b) <= MaxSummaryBytes
	}
	if fits() {
		return s
	}
	s.Note = ""
	if fits() {
		return s
	}
	for _, p := range []*string{&s.FullName, &s.GivenName, &s.FamilyName, &s.Nickname, &s.Org, &s.Title, &s.Birthday} {
		*p = LimitStr(*p, MaxNameLen)
	}
	for i := range s.Emails {
		s.Emails[i].Value = LimitStr(s.Emails[i].Value, MaxNameLen)
	}
	for i := range s.Addresses {
		a := &s.Addresses[i]
		for _, p := range []*string{&a.Street, &a.City, &a.Region, &a.PostalCode, &a.Country} {
			*p = LimitStr(*p, MaxNameLen)
		}
	}
	for i := range s.URLs {
		s.URLs[i] = LimitStr(s.URLs[i], MaxNameLen)
	}
	for !fits() {
		// One entry less from the longest list.
		n := []int{len(s.Emails), len(s.Phones), len(s.Addresses), len(s.URLs), len(s.Categories)}
		longest := 0
		for i := range n {
			if n[i] > n[longest] {
				longest = i
			}
		}
		if n[longest] == 0 {
			break // only the cut names are left: they fit
		}
		switch longest {
		case 0:
			s.Emails = s.Emails[:n[0]-1]
		case 1:
			s.Phones = s.Phones[:n[1]-1]
		case 2:
			s.Addresses = s.Addresses[:n[2]-1]
		case 3:
			s.URLs = s.URLs[:n[3]-1]
		case 4:
			s.Categories = s.Categories[:n[4]-1]
		}
	}
	return s
}

func typeOf(f *vcard.Field) string {
	for _, t := range f.Params.Types() {
		switch t = strings.ToLower(t); t {
		case "internet", "pref", "voice", "x400":
		default:
			return t
		}
	}
	return ""
}

// FieldsOf reads the edited fields of a card.
func FieldsOf(c vcard.Card) Fields {
	f := Fields{FullName: CardName(c), Nickname: c.Value(vcard.FieldNickname), Title: c.Value(vcard.FieldTitle),
		Birthday: c.Value(vcard.FieldBirthday), Note: c.Value(vcard.FieldNote),
		Emails: []TypedValue{}, Phones: []TypedValue{}, Addresses: []Address{}, URLs: []string{}}
	if n := c.Name(); n != nil {
		f.GivenName, f.FamilyName = n.GivenName, n.FamilyName
	}
	f.Org = strings.Trim(strings.ReplaceAll(c.Value(vcard.FieldOrganization), ";", ", "), ", ")
	for _, e := range c[vcard.FieldEmail] {
		f.Emails = append(f.Emails, TypedValue{Type: typeOf(e), Value: strings.TrimPrefix(e.Value, "mailto:")})
	}
	for _, t := range c[vcard.FieldTelephone] {
		f.Phones = append(f.Phones, TypedValue{Type: typeOf(t), Value: strings.TrimPrefix(t.Value, "tel:")})
	}
	for _, a := range c.Addresses() {
		f.Addresses = append(f.Addresses, Address{Type: typeOf(a.Field), Street: a.StreetAddress, City: a.Locality,
			Region: a.Region, PostalCode: a.PostalCode, Country: a.Country})
	}
	f.URLs = append(f.URLs, c.Values(vcard.FieldURL)...)
	f.Categories = CategoriesOf(c)
	return f
}

// Validate checks and normalizes fields the web app sends; the error is
// FieldErrors.
func (in *Fields) Validate() error {
	bad := map[string]string{}
	for _, f := range []struct {
		key string
		v   string
	}{{"fullName", in.FullName}, {"givenName", in.GivenName}, {"familyName", in.FamilyName}, {"nickname", in.Nickname},
		{"org", in.Org}, {"title", in.Title}} {
		if TooLong(f.v, MaxContactText) {
			bad[f.key] = "At most " + strconv.Itoa(MaxContactText) + " characters."
		}
	}
	in.FullName = Clean(in.FullName, 4*MaxContactText)
	in.GivenName, in.FamilyName = NoSemi(in.GivenName, 4*MaxContactText), NoSemi(in.FamilyName, 4*MaxContactText)
	in.Nickname, in.Org, in.Title = Clean(in.Nickname, 4*MaxContactText), Clean(in.Org, 4*MaxContactText), Clean(in.Title, 4*MaxContactText)
	in.Note = strings.TrimSpace(MultiLine(in.Note))
	if in.FullName == "" {
		in.FullName = strings.TrimSpace(in.GivenName + " " + in.FamilyName)
	}
	if in.FullName == "" && len(in.Emails) > 0 {
		in.FullName = Clean(in.Emails[0].Value, 4*MaxContactEmail)
	}
	if in.FullName == "" {
		bad["fullName"] = "Enter a name or an email address."
	}
	tooMany := "At most " + strconv.Itoa(MaxContactList) + " entries."
	for _, l := range []struct {
		key string
		n   int
	}{{"emails", len(in.Emails)}, {"phones", len(in.Phones)}, {"addresses", len(in.Addresses)}, {"urls", len(in.URLs)},
		{"categories", len(in.Categories)}} {
		if l.n > MaxContactList {
			bad[l.key] = tooMany
		}
	}
	for i, e := range in.Emails {
		if TooLong(e.Value, MaxContactEmail) {
			bad["emails"] = "An email address has at most " + strconv.Itoa(MaxContactEmail) + " characters."
			continue
		}
		e.Value = Clean(e.Value, 4*MaxContactEmail)
		if e.Value != "" && (!strings.Contains(e.Value, "@") || strings.ContainsAny(e.Value, " <>")) {
			bad["emails"] = "\"" + e.Value + "\" is not an email address."
		}
		in.Emails[i] = e
	}
	for _, p := range in.Phones {
		if TooLong(p.Value, MaxContactPhone) {
			bad["phones"] = "A phone number has at most " + strconv.Itoa(MaxContactPhone) + " characters."
		}
	}
	for _, a := range in.Addresses {
		for _, v := range []string{a.Street, a.City, a.Region, a.PostalCode, a.Country} {
			if TooLong(v, MaxContactText) {
				bad["addresses"] = "An address line has at most " + strconv.Itoa(MaxContactText) + " characters."
			}
		}
	}
	for _, u := range in.URLs {
		if TooLong(u, MaxContactURL) {
			bad["urls"] = "A URL has at most " + strconv.Itoa(MaxContactURL) + " characters."
		}
	}
	for _, c := range in.Categories {
		if TooLong(c, 100) {
			bad["categories"] = "A group name has at most 100 characters."
		}
	}
	if b, ok := Birthday(in.Birthday); ok {
		in.Birthday = b
	} else {
		bad["birthday"] = "Enter a valid date (YYYY-MM-DD, or --MM-DD without a year)."
	}
	if utf8.RuneCountInString(in.Note) > MaxContactNote {
		bad["note"] = "The note is too long."
	}
	return fieldErrors(bad)
}

// Birthday checks a BDAY and returns it as YYYY-MM-DD, or --MM-DD for a date
// without a year. It accepts the basic forms (19900102, --0102) and a time
// after the date, which CardDAV clients write, and refuses dates that do not
// exist (2026-02-30).
func Birthday(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", true
	}
	if i := strings.IndexAny(s, "T "); i > 0 {
		s = s[:i]
	}
	if md, ok := strings.CutPrefix(s, "--"); ok {
		for _, l := range []string{"01-02", "0102"} {
			if t, err := time.Parse("2006-"+l, "2000-"+md); err == nil { // 2000: 29 February exists
				return t.Format("--01-02"), true
			}
		}
		return "", false
	}
	for _, l := range []string{"2006-01-02", "20060102"} {
		if t, err := time.Parse(l, s); err == nil {
			return t.Format("2006-01-02"), true
		}
	}
	return "", false
}

// CheckCard applies the contact field limits to a card a CardDAV client
// PUTs or the web app imports. The note is left to the object size limit:
// clients keep long notes, and nothing is derived from it.
func CheckCard(c vcard.Card) error {
	bad := func(what string) error { return fmt.Errorf("%w: %s", ErrInvalidData, what) }
	for _, k := range []string{vcard.FieldFormattedName, vcard.FieldName, vcard.FieldNickname, vcard.FieldOrganization,
		vcard.FieldTitle, vcard.FieldRole, vcard.FieldAddress} {
		for _, f := range c[k] {
			for _, part := range strings.Split(f.Value, ";") { // the components of N, ORG and ADR
				if TooLong(part, MaxContactText) {
					return bad(k + " too long")
				}
			}
		}
	}
	for _, k := range []string{vcard.FieldEmail, vcard.FieldTelephone, vcard.FieldAddress, vcard.FieldURL} {
		if len(c[k]) > MaxContactList {
			return bad("too many " + k)
		}
	}
	for _, f := range c[vcard.FieldEmail] {
		if TooLong(strings.TrimPrefix(f.Value, "mailto:"), MaxContactEmail) {
			return bad("EMAIL too long")
		}
	}
	for _, f := range c[vcard.FieldTelephone] {
		if TooLong(strings.TrimPrefix(f.Value, "tel:"), MaxContactPhone) {
			return bad("TEL too long")
		}
	}
	for _, f := range c[vcard.FieldURL] {
		if TooLong(f.Value, MaxContactURL) {
			return bad("URL too long")
		}
	}
	if len(CategoriesOf(c)) > MaxContactList {
		return bad("too many CATEGORIES")
	}
	return nil
}

func typed(t string) vcard.Params {
	t = strings.ToLower(Clean(t, 30))
	if t == "" || strings.ContainsAny(t, ";:,=\"") {
		return vcard.Params{}
	}
	return vcard.Params{vcard.ParamType: {t}}
}

// ApplyFields writes the edited properties into card and keeps the rest.
func ApplyFields(c vcard.Card, f Fields, now time.Time) {
	for _, k := range []string{vcard.FieldFormattedName, vcard.FieldName, vcard.FieldNickname, vcard.FieldEmail, vcard.FieldTelephone,
		vcard.FieldOrganization, vcard.FieldTitle, vcard.FieldBirthday, vcard.FieldNote, vcard.FieldAddress, vcard.FieldURL} {
		delete(c, k)
	}
	c.SetValue(vcard.FieldFormattedName, f.FullName)
	c.SetName(&vcard.Name{GivenName: f.GivenName, FamilyName: f.FamilyName})
	set := func(k, v string) {
		if v = Clean(v, 4*MaxContactText); v != "" {
			c.SetValue(k, v)
		}
	}
	set(vcard.FieldNickname, f.Nickname)
	set(vcard.FieldOrganization, strings.ReplaceAll(f.Org, ";", ","))
	set(vcard.FieldTitle, f.Title)
	set(vcard.FieldBirthday, f.Birthday)
	if n := strings.TrimSpace(MultiLine(f.Note)); n != "" {
		c.SetValue(vcard.FieldNote, LimitStr(n, 4*MaxContactNote))
	}
	for _, e := range f.Emails {
		if e.Value != "" {
			c.Add(vcard.FieldEmail, &vcard.Field{Value: e.Value, Params: typed(e.Type)})
		}
	}
	for _, t := range f.Phones {
		if v := Clean(t.Value, 4*MaxContactPhone); v != "" {
			c.Add(vcard.FieldTelephone, &vcard.Field{Value: v, Params: typed(t.Type)})
		}
	}
	for _, a := range f.Addresses {
		n := 4 * MaxContactText
		ad := &vcard.Address{Field: &vcard.Field{Params: typed(a.Type)}, StreetAddress: NoSemi(a.Street, n),
			Locality: NoSemi(a.City, n), Region: NoSemi(a.Region, n), PostalCode: NoSemi(a.PostalCode, n), Country: NoSemi(a.Country, n)}
		if ad.StreetAddress+ad.Locality+ad.Region+ad.PostalCode+ad.Country != "" {
			c.AddAddress(ad)
		}
	}
	for _, u := range f.URLs {
		if u = Clean(u, 4*MaxContactURL); u != "" {
			c.AddValue(vcard.FieldURL, u)
		}
	}
	if f.Categories == nil {
		f.Categories = CategoriesOf(c)
	}
	SetCategories(c, f.Categories)
	c.SetRevision(now)
}

// NewCard is an empty vCard 3.0 with the UID.
func NewCard(uid string) vcard.Card {
	c := vcard.Card{}
	c.SetValue(vcard.FieldVersion, "3.0")
	c.SetValue(vcard.FieldProductID, "-//Uplance Mail//Contacts//EN")
	c.SetValue(vcard.FieldUID, uid)
	return c
}

// EncodeCard writes a card the way every client reads it back.
func EncodeCard(c vcard.Card) ([]byte, error) {
	// go-vcard escapes backslash, LF and comma, but writes a CR as it is,
	// which ends the line. Values keep their line breaks as LF (escaped by
	// go-vcard), parameters lose them.
	for _, fs := range c {
		for _, f := range fs {
			f.Value = MultiLine(f.Value)
			for k, vs := range f.Params {
				for i := range vs {
					vs[i] = OneLine(vs[i])
				}
				f.Params[k] = vs
			}
		}
	}
	var b bytes.Buffer
	if err := vcard.NewEncoder(&b).Encode(c); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidData, err)
	}
	return escapeSemicolons(UnescapeURIs(b.Bytes())), nil
}

// propName is the upper-case name of an encoded content line, without its
// group, and the index of the colon before its value (-1 if none).
func propName(l []byte) (string, int) {
	colon := bytes.IndexByte(l, ':')
	if colon < 0 {
		return "", -1
	}
	name := string(l[:colon])
	if j := strings.IndexByte(name, ';'); j >= 0 {
		name = name[:j]
	}
	if j := strings.LastIndexByte(name, '.'); j >= 0 {
		name = name[j+1:]
	}
	return strings.ToUpper(name), colon
}

// escapeSemicolons escapes the semicolons go-vcard leaves bare in text
// properties (DecodeVCards undoes it).
func escapeSemicolons(data []byte) []byte {
	lines := bytes.Split(data, []byte("\r\n"))
	for i, l := range lines {
		if !bytes.ContainsRune(l, ';') {
			continue
		}
		name, colon := propName(l)
		if !textProps[name] {
			continue
		}
		v := l[colon+1:]
		out := append([]byte{}, l[:colon+1]...)
		for j := 0; j < len(v); j++ {
			switch v[j] {
			case '\\': // an escape: copy it with the character it escapes
				out = append(out, v[j])
				if j+1 < len(v) {
					j++
					out = append(out, v[j])
				}
			case ';':
				out = append(out, '\\', ';')
			default:
				out = append(out, v[j])
			}
		}
		lines[i] = out
	}
	return bytes.Join(lines, []byte("\r\n"))
}

// ---------------------------------------------------------------- groups and URIs

// CategoriesOf lists a card's CATEGORIES (several properties or one comma
// list), without duplicates.
func CategoriesOf(c vcard.Card) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, f := range c[vcard.FieldCategories] {
		for _, v := range strings.Split(f.Value, ",") {
			v = strings.TrimSpace(v)
			if v != "" && !seen[strings.ToLower(v)] {
				seen[strings.ToLower(v)] = true
				out = append(out, v)
			}
		}
	}
	return out
}

// SetCategories writes one CATEGORIES property per group: go-vcard escapes
// the commas of a list, which would make it a single category.
func SetCategories(c vcard.Card, cats []string) {
	delete(c, vcard.FieldCategories)
	seen := map[string]bool{}
	for _, v := range cats {
		v = strings.TrimSpace(strings.ReplaceAll(Clean(v, 100), ",", " "))
		if v == "" || seen[strings.ToLower(v)] {
			continue
		}
		seen[strings.ToLower(v)] = true
		c.Add(vcard.FieldCategories, &vcard.Field{Value: v, Params: vcard.Params{}})
	}
}

// uriProps hold URIs, whose commas must not be escaped (a "data:" photo
// would break).
var uriProps = map[string]bool{"PHOTO": true, "LOGO": true, "SOUND": true, "KEY": true, "URL": true, "MEMBER": true,
	"SOURCE": true, "IMPP": true, "GEO": true, "FBURL": true, "CALURI": true, "CALADRURI": true}

// UnescapeURIs undoes go-vcard's comma escaping on URI properties.
func UnescapeURIs(data []byte) []byte {
	lines := bytes.Split(data, []byte("\r\n"))
	for i, l := range lines {
		if !bytes.Contains(l, []byte(`\,`)) {
			continue
		}
		colon := bytes.IndexByte(l, ':')
		if colon < 0 {
			continue
		}
		name := string(l[:colon])
		if j := strings.IndexByte(name, ';'); j >= 0 {
			name = name[:j]
		}
		if j := strings.LastIndexByte(name, '.'); j >= 0 {
			name = name[j+1:]
		}
		if uriProps[strings.ToUpper(name)] {
			lines[i] = append(l[:colon+1:colon+1], bytes.ReplaceAll(l[colon+1:], []byte(`\,`), []byte(","))...)
		}
	}
	return bytes.Join(lines, []byte("\r\n"))
}

// ---------------------------------------------------------------- photo

// PhotoOf returns an embedded photo and its sniffed type ("" when the card
// has none or links to one elsewhere).
func PhotoOf(c vcard.Card) ([]byte, string) {
	f := c.Get(vcard.FieldPhoto)
	if f == nil {
		return nil, ""
	}
	v := strings.TrimSpace(f.Value)
	var raw string
	switch {
	case strings.HasPrefix(strings.ToLower(v), "data:"):
		i := strings.IndexByte(v, ',')
		if i < 0 || !strings.Contains(strings.ToLower(v[:i]), ";base64") {
			return nil, ""
		}
		raw = v[i+1:]
	case strings.EqualFold(f.Params.Get("ENCODING"), "b") || strings.EqualFold(f.Params.Get("ENCODING"), "base64"):
		raw = v
	default:
		return nil, ""
	}
	raw = strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, raw)
	b, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		if b, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(raw, "=")); err != nil {
			return nil, ""
		}
	}
	return b, ImageType(b)
}

// ImageType sniffs the image types a photo may have: the signatures
// http.DetectContentType matches for them (WHATWG MIME sniffing), without
// pulling net/http into the browser build.
func ImageType(b []byte) string {
	switch {
	case bytes.HasPrefix(b, []byte("\xFF\xD8\xFF")):
		return "image/jpeg"
	case bytes.HasPrefix(b, []byte("\x89PNG\x0D\x0A\x1A\x0A")):
		return "image/png"
	case bytes.HasPrefix(b, []byte("GIF87a")), bytes.HasPrefix(b, []byte("GIF89a")):
		return "image/gif"
	case len(b) >= 14 && string(b[:4]) == "RIFF" && string(b[8:14]) == "WEBPVP":
		return "image/webp"
	}
	return ""
}

// SetPhoto embeds an image the way the card's vCard version expects it (nil
// removes the photo).
func SetPhoto(c vcard.Card, img []byte, ct string) {
	delete(c, vcard.FieldPhoto)
	if img == nil {
		return
	}
	enc := base64.StdEncoding.EncodeToString(img)
	if strings.HasPrefix(c.Value(vcard.FieldVersion), "4") {
		c.Add(vcard.FieldPhoto, &vcard.Field{Value: "data:" + ct + ";base64," + enc, Params: vcard.Params{}})
		return
	}
	c.Add(vcard.FieldPhoto, &vcard.Field{Value: enc, Params: vcard.Params{"ENCODING": {"b"},
		vcard.ParamType: {strings.ToUpper(strings.TrimPrefix(ct, "image/"))}}})
}

// CheckPhoto checks an image the web app uploads (base64, optionally a data:
// URL) and returns it with its type; the error is FieldErrors.
func CheckPhoto(s string) ([]byte, string, error) {
	if i := strings.IndexByte(s, ','); strings.HasPrefix(s, "data:") && i > 0 {
		s = s[i+1:]
	}
	img, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(img) == 0 {
		return nil, "", FieldErrors{"photo": "The photo could not be read."}
	}
	if len(img) > MaxPhotoBytes {
		return nil, "", FieldErrors{"photo": "The photo is larger than 256 KB."}
	}
	ct := ImageType(img)
	if ct == "" {
		return nil, "", FieldErrors{"photo": "Use a JPEG, PNG, WebP or GIF image."}
	}
	return img, ct, nil
}

// ---------------------------------------------------------------- merge and import

func addUnique[T any](dst []T, src []T, key func(T) string) []T {
	have := map[string]bool{}
	for _, x := range dst {
		have[key(x)] = true
	}
	for _, x := range src {
		if k := key(x); k != "" && !have[k] {
			have[k] = true
			dst = append(dst, x)
		}
	}
	return dst
}

// Merge folds others into keep: their addresses, numbers, URLs and groups
// are added, empty fields are filled, notes are appended, and the first
// photo is taken when keep has none. The error is FieldErrors when the
// merged contact breaks a limit; keep is then unchanged.
func Merge(keep vcard.Card, others []vcard.Card, now time.Time) error {
	f := FieldsOf(keep)
	low := func(s string) string { return strings.ToLower(strings.TrimSpace(s)) }
	digits := func(s string) string {
		return strings.Map(func(r rune) rune {
			if r >= '0' && r <= '9' || r == '+' {
				return r
			}
			return -1
		}, s)
	}
	var photo *vcard.Field
	for _, other := range others {
		g := FieldsOf(other)
		f.Emails = addUnique(f.Emails, g.Emails, func(v TypedValue) string { return low(v.Value) })
		f.Phones = addUnique(f.Phones, g.Phones, func(v TypedValue) string { return digits(v.Value) })
		f.Addresses = addUnique(f.Addresses, g.Addresses, func(a Address) string {
			return low(a.Street + "|" + a.City + "|" + a.PostalCode + "|" + a.Country)
		})
		f.URLs = addUnique(f.URLs, g.URLs, low)
		f.Categories = addUnique(f.Categories, g.Categories, low)
		for _, p := range []struct{ dst, src *string }{{&f.GivenName, &g.GivenName}, {&f.FamilyName, &g.FamilyName},
			{&f.Nickname, &g.Nickname}, {&f.Org, &g.Org}, {&f.Title, &g.Title}, {&f.Birthday, &g.Birthday}} {
			if strings.TrimSpace(*p.dst) == "" {
				*p.dst = *p.src
			}
		}
		if n := strings.TrimSpace(g.Note); n != "" && !strings.Contains(f.Note, n) {
			f.Note = strings.TrimSpace(f.Note + "\n\n" + n)
		}
		if keep.Get(vcard.FieldPhoto) == nil && photo == nil {
			photo = other.Get(vcard.FieldPhoto)
		}
	}
	if err := f.Validate(); err != nil {
		return err
	}
	if photo != nil {
		keep.Add(vcard.FieldPhoto, photo)
	}
	ApplyFields(keep, f, now)
	return nil
}

// PrepareImport readies an imported card for storing: it applies the field
// limits (an error means the card is skipped), adds VERSION when missing and
// a UID when there is none. It returns the UID.
func PrepareImport(c vcard.Card) (string, error) {
	if err := CheckCard(c); err != nil {
		return "", err
	}
	if c.Get(vcard.FieldVersion) == nil {
		c.SetValue(vcard.FieldVersion, "3.0")
	}
	uid := strings.TrimSpace(c.Value(vcard.FieldUID))
	if uid == "" {
		uid = NewUID()
		c.SetValue(vcard.FieldUID, uid)
	}
	return uid, nil
}

// JoinVCards writes stored cards one after the other as one .vcf file.
func JoinVCards(cards [][]byte) []byte {
	var b bytes.Buffer
	for _, c := range cards {
		b.Write(bytes.TrimRight(c, "\r\n"))
		b.WriteString("\r\n")
	}
	return b.Bytes()
}
