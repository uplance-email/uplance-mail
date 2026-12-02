package backup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"
)

// Remote is one archive in the bucket.
type Remote struct {
	Key          string    `json:"key"`
	Host         string    `json:"host"`
	CreatedAt    time.Time `json:"createdAt"` // from the name (UTC)
	Size         int64     `json:"size"`
	HasManifest  bool      `json:"hasManifest"` // the upload completed
	ManifestKey  string    `json:"manifestKey"`
	LastModified time.Time `json:"lastModified"`
}

// ListRemote lists the archives under prefix, newest first.
func ListRemote(ctx context.Context, b Bucket, prefix string) ([]Remote, error) {
	objs, err := b.List(ctx, prefix)
	if err != nil {
		return nil, err
	}
	manifests := map[string]bool{}
	for _, o := range objs {
		if strings.HasSuffix(o.Key, manifestExt) {
			manifests[o.Key] = true
		}
	}
	var out []Remote
	for _, o := range objs {
		name := strings.TrimPrefix(o.Key, prefix)
		if strings.Contains(name, "/") {
			continue
		}
		t, host, ok := parseArchiveName(name)
		if !ok {
			continue
		}
		mk := strings.TrimSuffix(o.Key, archiveExt) + manifestExt
		out = append(out, Remote{Key: o.Key, Host: host, CreatedAt: t, Size: o.Size, HasManifest: manifests[mk],
			ManifestKey: mk, LastModified: o.LastModified})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

// FetchManifest downloads the JSON manifest next to an archive.
func FetchManifest(ctx context.Context, b Bucket, archiveKey string) (*Manifest, error) {
	rc, err := b.Get(ctx, strings.TrimSuffix(archiveKey, archiveExt)+manifestExt)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	var m Manifest
	if err := json.NewDecoder(io.LimitReader(rc, 1<<20)).Decode(&m); err != nil {
		return nil, fmt.Errorf("backup: manifest: %w", err)
	}
	return &m, nil
}

// SelectPrune applies the retention policy to archives (any order) and
// returns those to delete. Per rule, walking from newest to oldest, the
// newest archive of each of the last N days / ISO weeks / months (in
// loc) is kept; everything kept by no rule is pruned. The newest archive is
// always kept, and with all counts zero nothing is pruned.
func SelectPrune(archives []Remote, keep Keep, loc *time.Location) []Remote {
	if keep.Daily <= 0 && keep.Weekly <= 0 && keep.Monthly <= 0 || len(archives) == 0 {
		return nil
	}
	as := append([]Remote(nil), archives...)
	sort.Slice(as, func(i, j int) bool { return as[i].CreatedAt.After(as[j].CreatedAt) })
	kept := map[string]bool{as[0].Key: true}
	rule := func(n int, bucket func(t time.Time) string) {
		seen := map[string]bool{}
		for _, a := range as {
			if len(seen) >= n {
				return
			}
			b := bucket(a.CreatedAt.In(loc))
			if !seen[b] {
				seen[b] = true
				kept[a.Key] = true
			}
		}
	}
	rule(keep.Daily, func(t time.Time) string { return t.Format("2006-01-02") })
	rule(keep.Weekly, func(t time.Time) string { y, w := t.ISOWeek(); return fmt.Sprintf("%d-W%02d", y, w) })
	rule(keep.Monthly, func(t time.Time) string { return t.Format("2006-01") })
	var out []Remote
	for _, a := range as {
		if !kept[a.Key] {
			out = append(out, a)
		}
	}
	return out
}

// Prune deletes the archives of this host that the retention policy no
// longer keeps (with their manifests). current, the archive just uploaded,
// is never deleted. Archives of other hosts sharing the prefix are left
// alone. Archives without a manifest (an upload that died) count for no
// rule and are deleted once they are a day old.
func (r *Runner) Prune(ctx context.Context, current string) ([]string, error) {
	all, err := ListRemote(ctx, r.Bucket, r.Cfg.Prefix)
	if err != nil {
		return nil, err
	}
	host := safeHost(r.Host)
	var complete, drop []Remote
	for _, a := range all {
		switch {
		case a.Host != host:
		case a.HasManifest || a.Key == current:
			complete = append(complete, a)
		case r.now().Sub(a.CreatedAt) > 24*time.Hour:
			drop = append(drop, a) // an upload that never finished
		}
	}
	var pruned []string
	var errs []error
	for _, a := range append(drop, SelectPrune(complete, r.Cfg.Keep, time.Local)...) {
		if a.Key == current {
			continue
		}
		if err := r.Bucket.Delete(ctx, a.Key); err != nil {
			errs = append(errs, err)
			continue
		}
		if a.HasManifest {
			if err := r.Bucket.Delete(ctx, a.ManifestKey); err != nil {
				errs = append(errs, err)
			}
		}
		pruned = append(pruned, a.Key)
		r.log().Info("backup: pruned", "key", a.Key)
	}
	return pruned, errors.Join(errs...)
}
