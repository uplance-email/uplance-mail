package importer

import (
	"bufio"
	"encoding/base64"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"uplancemail/internal/store"
)

// Poste.io's Dovecot keeps mail in Maildir under <home>/Maildir. Folders are
// read in both Dovecot layouts:
//
//	Maildir++ (default):  .Sent/  .Archive.2024/   hierarchy separator "."
//	LAYOUT=fs:            Sent/   Archive/2024/
//
// Folder names are modified UTF-7 (RFC 3501), as Dovecot stores them. Every
// folder is a directory with cur/ and new/ (tmp/ is ignored: half-delivered
// mail). Message files are "<time>.<unique>.<host>[,S=..][,W=..]:2,<flags>";
// the part before ":2," is stable across flag changes and new -> cur moves and
// is the message's import key.

// Folder is one Maildir folder of an account.
type Folder struct {
	Raw    string // name on disk relative to the root ("" = INBOX), e.g. ".Sent" or "Archive/2024"
	Name   string // decoded IMAP path with "/" separators, e.g. "Archive/2024"
	Dir    string
	Layout string // "inbox", "maildir++" or "fs"
}

// MaildirMessage is one message file.
type MaildirMessage struct {
	Path     string
	Key      string // unique part of the file name
	Size     int64
	ModTime  time.Time
	InNew    bool
	Flags    store.Flags
	Keywords []string
	Date     time.Time // chosen internal date
}

// isDir is false for a symlink: a link in the source must not pull files
// from outside it into the import.
func isDir(p string) bool {
	fi, err := os.Lstat(p)
	return err == nil && fi.IsDir()
}

func isMaildir(p string) bool {
	return isDir(filepath.Join(p, "cur")) || isDir(filepath.Join(p, "new"))
}

// ListFolders discovers the folders below a Maildir root.
func ListFolders(root string) ([]Folder, error) {
	var out []Folder
	if isMaildir(root) {
		out = append(out, Folder{Raw: "", Name: "INBOX", Dir: root, Layout: "inbox"})
	}
	ents, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	for _, e := range ents {
		n := e.Name()
		p := filepath.Join(root, n)
		if !e.IsDir() { // symlinks too (see isDir)
			continue
		}
		switch {
		case n == "." || n == ".." || n == "cur" || n == "new" || n == "tmp":
		case strings.HasPrefix(n, "."):
			if isMaildir(p) {
				parts := strings.Split(n[1:], ".")
				for i := range parts {
					parts[i] = decodeMUTF7(parts[i])
				}
				out = append(out, Folder{Raw: n, Name: strings.Join(parts, store.Delimiter), Dir: p, Layout: "maildir++"})
			}
		default:
			walkFS(root, n, &out)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if (out[i].Raw == "") != (out[j].Raw == "") {
			return out[i].Raw == ""
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

// walkFS adds the LAYOUT=fs folders at and below root/rel.
func walkFS(root, rel string, out *[]Folder) {
	p := filepath.Join(root, filepath.FromSlash(rel))
	if isMaildir(p) {
		parts := strings.Split(rel, "/")
		for i := range parts {
			parts[i] = decodeMUTF7(parts[i])
		}
		*out = append(*out, Folder{Raw: rel, Name: strings.Join(parts, store.Delimiter), Dir: p, Layout: "fs"})
	}
	if strings.Count(rel, "/") > 20 {
		return
	}
	ents, err := os.ReadDir(p)
	if err != nil {
		return
	}
	for _, e := range ents {
		n := e.Name()
		if !e.IsDir() || strings.HasPrefix(n, ".") || n == "cur" || n == "new" || n == "tmp" {
			continue
		}
		walkFS(root, rel+"/"+n, out)
	}
}

// specialNames maps well-known top-level folder names (lowercase) to
// special-use roles.
var specialNames = map[string]string{
	"inbox": store.SpecialInbox,
	"sent":  store.SpecialSent, "sent messages": store.SpecialSent, "sent items": store.SpecialSent,
	"sent mail": store.SpecialSent, "gesendet": store.SpecialSent, "gesendete objekte": store.SpecialSent,
	"gesendete elemente": store.SpecialSent,
	"drafts":             store.SpecialDrafts, "draft": store.SpecialDrafts, "entwürfe": store.SpecialDrafts,
	"junk": store.SpecialJunk, "spam": store.SpecialJunk, "junk e-mail": store.SpecialJunk,
	"junk email": store.SpecialJunk, "bulk mail": store.SpecialJunk,
	"trash": store.SpecialTrash, "deleted messages": store.SpecialTrash, "deleted items": store.SpecialTrash,
	"papierkorb": store.SpecialTrash, "bin": store.SpecialTrash, "gelöschte elemente": store.SpecialTrash,
	"archive": store.SpecialArchive, "archives": store.SpecialArchive, "archiv": store.SpecialArchive,
}

// SpecialUse returns the role of a folder's top-level component and the rest
// of its path ("" for the folder itself).
func SpecialUse(name string) (role, rest string) {
	first, rest, _ := strings.Cut(name, store.Delimiter)
	return specialNames[strings.ToLower(first)], rest
}

// readKeywords reads Dovecot's dovecot-keywords file: "<index> <keyword>"
// per line; index 0 is the filename letter 'a'.
func readKeywords(dir string) map[byte]string {
	p := filepath.Join(dir, "dovecot-keywords")
	if fi, err := os.Lstat(p); err != nil || !fi.Mode().IsRegular() { // not through a symlink
		return nil
	}
	f, err := os.Open(p)
	if err != nil {
		return nil
	}
	defer f.Close()
	out := map[byte]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		idx, kw, ok := strings.Cut(strings.TrimSpace(sc.Text()), " ")
		n, err := strconv.Atoi(idx)
		if ok && err == nil && n >= 0 && n < 26 {
			if _, err := store.NormalizeKeywords([]string{kw}); err == nil {
				out[byte('a'+n)] = kw
			}
		}
	}
	return out
}

// splitInfo splits a Maildir file name into its unique part and the flag
// letters. ":" is the standard separator; "!" and ";" are used where ":"
// cannot appear in file names.
func splitInfo(name string) (key, flags string) {
	for _, sep := range []string{":2,", "!2,", ";2,"} {
		if i := strings.LastIndex(name, sep); i > 0 {
			return name[:i], name[i+len(sep):]
		}
	}
	return name, ""
}

// ParseFlags maps Maildir flag letters to system flags and keywords.
func ParseFlags(letters string, kw map[byte]string) (store.Flags, []string) {
	var f store.Flags
	var kws []string
	for i := 0; i < len(letters); i++ {
		switch c := letters[i]; c {
		case 'S':
			f |= store.FlagSeen
		case 'R':
			f |= store.FlagAnswered
		case 'F':
			f |= store.FlagFlagged
		case 'T':
			f |= store.FlagDeleted
		case 'D':
			f |= store.FlagDraft
		case 'P':
			kws = append(kws, "$Forwarded")
		default:
			if k, ok := kw[c]; ok {
				kws = append(kws, k)
			}
		}
	}
	return f, kws
}

// filenameTime returns the delivery time encoded at the start of a Maildir
// file name (unix seconds), or zero.
func filenameTime(key string) time.Time {
	end := strings.IndexByte(key, '.')
	if end <= 0 {
		return time.Time{}
	}
	sec, err := strconv.ParseInt(key[:end], 10, 64)
	if err != nil || sec < 315532800 /* 1980 */ || sec > time.Now().Add(48*time.Hour).Unix() {
		return time.Time{}
	}
	return time.Unix(sec, 0)
}

// internalDate picks a message's INTERNALDATE. Dovecot stores it as the
// file's mtime (an IMAP APPEND sets it to the original date). A copy that
// did not preserve mtimes makes it later than the delivery time in the file
// name; then the file name wins.
func internalDate(key string, mtime time.Time) time.Time {
	ft := filenameTime(key)
	switch {
	case ft.IsZero():
		return mtime
	case mtime.IsZero() || mtime.Before(time.Unix(315532800, 0)) || mtime.After(ft.Add(24*time.Hour)):
		return ft
	}
	return mtime
}

// ListMessages returns the messages of a folder (cur/ and new/), oldest
// first.
func ListMessages(f Folder) ([]MaildirMessage, error) {
	kw := readKeywords(f.Dir)
	var out []MaildirMessage
	for _, sub := range []string{"cur", "new"} {
		ents, err := os.ReadDir(filepath.Join(f.Dir, sub))
		if os.IsNotExist(err) {
			continue
		} else if err != nil {
			return nil, err
		}
		for _, e := range ents {
			if !e.Type().IsRegular() || strings.HasPrefix(e.Name(), ".") {
				continue
			}
			fi, err := e.Info()
			if err != nil {
				continue // vanished
			}
			key, letters := splitInfo(e.Name())
			m := MaildirMessage{Path: filepath.Join(f.Dir, sub, e.Name()), Key: key, Size: fi.Size(),
				ModTime: fi.ModTime(), InNew: sub == "new"}
			if sub == "cur" {
				m.Flags, m.Keywords = ParseFlags(letters, kw)
			}
			m.Date = internalDate(key, fi.ModTime())
			out = append(out, m)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if !out[i].Date.Equal(out[j].Date) {
			return out[i].Date.Before(out[j].Date)
		}
		return out[i].Key < out[j].Key
	})
	return out, nil
}

// decodeMUTF7 decodes an IMAP modified UTF-7 name; invalid input is
// returned unchanged.
func decodeMUTF7(s string) string {
	if !strings.Contains(s, "&") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '&' {
			b.WriteByte(s[i])
			continue
		}
		end := strings.IndexByte(s[i+1:], '-')
		if end < 0 {
			return s
		}
		enc := s[i+1 : i+1+end]
		i += end + 1
		if enc == "" {
			b.WriteByte('&')
			continue
		}
		raw, err := base64.RawStdEncoding.DecodeString(strings.ReplaceAll(enc, ",", "/"))
		if err != nil || len(raw)%2 != 0 {
			return s
		}
		u := make([]uint16, len(raw)/2)
		for j := range u {
			u[j] = uint16(raw[2*j])<<8 | uint16(raw[2*j+1])
		}
		b.WriteString(string(utf16.Decode(u)))
	}
	return b.String()
}

// crlfReader converts bare LF line endings (as Dovecot stores them) to
// CRLF, which IMAP and SMTP require.
type crlfReader struct {
	r    *bufio.Reader
	prev byte
	cr   bool // a '\n' is pending after an inserted '\r'
}

func newCRLFReader(r io.Reader) io.Reader { return &crlfReader{r: bufio.NewReaderSize(r, 64<<10)} }

func (c *crlfReader) Read(p []byte) (int, error) {
	n := 0
	for n < len(p) {
		if c.cr {
			p[n], c.prev, c.cr = '\n', '\n', false
			n++
			continue
		}
		b, err := c.r.ReadByte()
		if err != nil {
			if n > 0 {
				return n, nil
			}
			return 0, err
		}
		if b == '\n' && c.prev != '\r' {
			p[n], c.prev, c.cr = '\r', '\r', true
			n++
			continue
		}
		p[n], c.prev = b, b
		n++
	}
	return n, nil
}
