package webmail

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"uplancemail/internal/app"
	"uplancemail/internal/httpapi"
)

// Uploaded attachments wait on disk until a draft or send uses them (they are
// then copied into the message) and are removed after uploadTTL either way.
const uploadTTL = 24 * time.Hour

// UploadDTO describes one uploaded file.
type UploadDTO struct {
	ID          string `json:"id"`
	Filename    string `json:"filename"`
	ContentType string `json:"contentType"`
	Size        int64  `json:"size"`
}

// Limits on uploads waiting per user: a message cannot carry more than
// MaxMessageBytes anyway, so more pending bytes than that only fill the disk.
const (
	maxPendingUploads  = 50
	uploadsPerUserHour = 60
	uploadsPerIPHour   = 300
)

type uploads struct {
	dir      string // <data>/webmail/uploads
	maxSize  int64  // one file
	maxTotal int64  // all pending files of one user
	maxFiles int    // pending files of one user

	locks sync.Map // user id -> *sync.Mutex; serializes a user's saves for the caps
}

var uploadsByApp sync.Map // *app.App -> *uploads

func uploadsFor(a *app.App) *uploads {
	// Room for base64 (4/3) and the rest of the message.
	max := a.Cfg.MaxMessageBytes * 7 / 10
	u, _ := uploadsByApp.LoadOrStore(a, &uploads{dir: filepath.Join(a.Cfg.DataDir, "webmail", "uploads"),
		maxSize: max, maxTotal: a.Cfg.MaxMessageBytes, maxFiles: maxPendingUploads})
	return u.(*uploads)
}

func (u *uploads) lock(userID int64) func() {
	m, _ := u.locks.LoadOrStore(userID, &sync.Mutex{})
	mu := m.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

// usage counts a user's pending files and their bytes.
func (u *uploads) usage(userID int64) (files int, bytes int64) {
	entries, err := os.ReadDir(u.userDir(userID))
	if err != nil {
		return 0, 0
	}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".bin") {
			continue
		}
		if info, err := e.Info(); err == nil {
			files++
			bytes += info.Size()
		}
	}
	return files, bytes
}

func (u *uploads) fullError() error {
	return &httpapi.Error{Status: http.StatusInsufficientStorage, Code: "uploads_full",
		Message: "Too many attachments waiting (at most " + strconv.Itoa(u.maxFiles) + " files, " +
			strconv.FormatInt(u.maxTotal>>20, 10) + " MB in total). Send or discard a draft, or remove attachments, first."}
}

func (u *uploads) userDir(userID int64) string {
	return filepath.Join(u.dir, strconv.FormatInt(userID, 10))
}

func validUploadID(id string) bool {
	if len(id) != 32 {
		return false
	}
	_, err := hex.DecodeString(id)
	return err == nil
}

// open returns the stored file and its description; ErrNotFound for unknown
// or foreign ids.
func (u *uploads) open(userID int64, id string) (*os.File, *UploadDTO, error) {
	if !validUploadID(id) {
		return nil, nil, httpapi.ErrNotFound
	}
	base := filepath.Join(u.userDir(userID), id)
	raw, err := os.ReadFile(base + ".json")
	if err != nil {
		return nil, nil, httpapi.ErrNotFound
	}
	var d UploadDTO
	if err := json.Unmarshal(raw, &d); err != nil {
		return nil, nil, httpapi.ErrNotFound
	}
	f, err := os.Open(base + ".bin")
	if err != nil {
		return nil, nil, httpapi.ErrNotFound
	}
	return f, &d, nil
}

func (u *uploads) remove(userID int64, id string) {
	if !validUploadID(id) {
		return
	}
	base := filepath.Join(u.userDir(userID), id)
	_ = os.Remove(base + ".bin")
	_ = os.Remove(base + ".json")
}

// sweep deletes uploads older than ttl.
func (u *uploads) sweep(ttl time.Duration) {
	cutoff := time.Now().Add(-ttl)
	users, err := os.ReadDir(u.dir)
	if err != nil {
		return
	}
	for _, ud := range users {
		dir := filepath.Join(u.dir, ud.Name())
		files, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, f := range files {
			if info, err := f.Info(); err == nil && info.ModTime().Before(cutoff) {
				_ = os.Remove(filepath.Join(dir, f.Name()))
			}
		}
	}
}

func cleanFilename(name string) string {
	name = strings.ReplaceAll(name, "\\", "/")
	name = filepath.Base("/" + name)
	name = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == '"' {
			return -1
		}
		return r
	}, name)
	name = strings.TrimSpace(name)
	if name == "" || name == "/" || name == "." {
		name = "attachment"
	}
	if r := []rune(name); len(r) > 200 {
		name = string(r[len(r)-200:])
	}
	return name
}

func cleanContentType(ct string) string {
	mt, _, err := mime.ParseMediaType(ct)
	if err != nil || !strings.Contains(mt, "/") {
		return "application/octet-stream"
	}
	return strings.ToLower(mt)
}

// POST /api/attachments (multipart/form-data, one part named "file")
func (h *handlers) upload(w http.ResponseWriter, r *http.Request) error {
	user := httpapi.UserFrom(r.Context())
	now := time.Now()
	if retry := h.uploadIPRate.allow(h.api.ClientIP(r), now); retry > 0 {
		return rateLimited(retry, "uploads")
	}
	if retry := h.uploadUserRate.allow(strconv.FormatInt(user.ID, 10), now); retry > 0 {
		return rateLimited(retry, "uploads")
	}
	r.Body = http.MaxBytesReader(w, r.Body, h.uploads.maxSize+64<<10)
	mr, err := r.MultipartReader()
	if err != nil {
		return httpapi.BadRequest("bad_upload", "Send the file as multipart/form-data")
	}
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			return httpapi.BadRequest("bad_upload", "No file in the upload")
		}
		if err != nil {
			var tooBig *http.MaxBytesError
			if errors.As(err, &tooBig) {
				return tooLarge(h.uploads.maxSize)
			}
			return httpapi.BadRequest("bad_upload", "Malformed upload")
		}
		if part.FormName() != "file" {
			part.Close()
			continue
		}
		dto, err := h.uploads.save(user.ID, part.FileName(), part.Header.Get("Content-Type"), part)
		part.Close()
		if err != nil {
			return err
		}
		httpapi.JSON(w, http.StatusCreated, dto)
		return nil
	}
}

func tooLarge(max int64) error {
	return &httpapi.Error{Status: http.StatusRequestEntityTooLarge, Code: "too_large",
		Message: "The file is too large (at most " + strconv.FormatInt(max>>20, 10) + " MB)"}
}

func (u *uploads) save(userID int64, filename, contentType string, body io.Reader) (*UploadDTO, error) {
	unlock := u.lock(userID)
	defer unlock()
	files, used := u.usage(userID)
	if files >= u.maxFiles || used >= u.maxTotal {
		return nil, u.fullError()
	}
	limit := min(u.maxSize, u.maxTotal-used)
	dir := u.userDir(userID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	var idb [16]byte
	_, _ = rand.Read(idb[:])
	id := hex.EncodeToString(idb[:])
	base := filepath.Join(dir, id)
	f, err := os.OpenFile(base+".bin", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	n, err := io.Copy(f, io.LimitReader(body, limit+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && n > limit {
		if limit < u.maxSize {
			err = u.fullError()
		} else {
			err = tooLarge(u.maxSize)
		}
	}
	if err != nil {
		_ = os.Remove(base + ".bin")
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			return nil, tooLarge(u.maxSize)
		}
		return nil, err
	}
	d := &UploadDTO{ID: id, Filename: cleanFilename(filename), ContentType: cleanContentType(contentType), Size: n}
	meta, _ := json.Marshal(d)
	if err := os.WriteFile(base+".json", meta, 0o600); err != nil {
		_ = os.Remove(base + ".bin")
		return nil, err
	}
	return d, nil
}

// DELETE /api/attachments/{id}
func (h *handlers) deleteUpload(w http.ResponseWriter, r *http.Request) error {
	h.uploads.remove(httpapi.UserFrom(r.Context()).ID, r.PathValue("id"))
	httpapi.NoContent(w)
	return nil
}
