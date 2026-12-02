package backup

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
)

// Object is one entry of a bucket listing.
type Object struct {
	Key          string
	Size         int64
	LastModified time.Time
}

// Bucket is the S3 operations the backup needs. Only plain PutObject
// (multipart when streamed), ListObjectsV2, GetObject and DeleteObject are
// used, which every S3-compatible store (Garage, MinIO, AWS) supports.
type Bucket interface {
	// Put streams r to key; size -1 means unknown (multipart upload).
	Put(ctx context.Context, key string, r io.Reader, size int64, contentType string) error
	Get(ctx context.Context, key string) (io.ReadCloser, error)
	List(ctx context.Context, prefix string) ([]Object, error)
	Delete(ctx context.Context, key string) error
}

// partSize is the multipart chunk: the only buffer an upload holds.
const partSize = 16 << 20

// OpenBucket connects to the configured S3 bucket (no request is made).
func OpenBucket(c Config) (Bucket, error) {
	if !c.Ready() {
		return nil, ErrNotConfigured
	}
	lookup := minio.BucketLookupDNS
	if c.PathStyle {
		lookup = minio.BucketLookupPath
	}
	cl, err := minio.New(c.Endpoint, &minio.Options{
		Creds:        credentials.NewStaticV4(c.AccessKey, c.SecretKey, ""),
		Secure:       c.Secure,
		Region:       c.Region,
		BucketLookup: lookup,
	})
	if err != nil {
		return nil, fmt.Errorf("backup: s3 client: %w", err)
	}
	cl.SetAppInfo("uplancemail-backup", "1")
	return &s3Bucket{cl: cl, bucket: c.Bucket}, nil
}

type s3Bucket struct {
	cl     *minio.Client
	bucket string
}

func (b *s3Bucket) Put(ctx context.Context, key string, r io.Reader, size int64, contentType string) error {
	_, err := b.cl.PutObject(ctx, b.bucket, key, r, size, minio.PutObjectOptions{ContentType: contentType, PartSize: partSize, NumThreads: 1})
	return s3err("upload "+key, err)
}

func (b *s3Bucket) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	o, err := b.cl.GetObject(ctx, b.bucket, key, minio.GetObjectOptions{})
	if err != nil {
		return nil, s3err("download "+key, err)
	}
	// GetObject is lazy: Stat surfaces "no such key" and auth errors now.
	if _, err := o.Stat(); err != nil {
		o.Close()
		return nil, s3err("download "+key, err)
	}
	return o, nil
}

func (b *s3Bucket) List(ctx context.Context, prefix string) ([]Object, error) {
	var out []Object
	for o := range b.cl.ListObjects(ctx, b.bucket, minio.ListObjectsOptions{Prefix: prefix, Recursive: true}) {
		if o.Err != nil {
			return nil, s3err("list", o.Err)
		}
		out = append(out, Object{Key: o.Key, Size: o.Size, LastModified: o.LastModified})
	}
	return out, nil
}

func (b *s3Bucket) Delete(ctx context.Context, key string) error {
	return s3err("delete "+key, b.cl.RemoveObject(ctx, b.bucket, key, minio.RemoveObjectOptions{}))
}

// ErrNoSuchKey is returned by Get for a missing object.
var ErrNoSuchKey = errors.New("backup: no such object")

func s3err(op string, err error) error {
	if err == nil {
		return nil
	}
	if r := minio.ToErrorResponse(err); r.Code == "NoSuchKey" || r.StatusCode == http.StatusNotFound && r.Code != "NoSuchBucket" {
		return fmt.Errorf("backup: %s: %w", op, ErrNoSuchKey)
	}
	return fmt.Errorf("backup: s3 %s: %w", op, err)
}

// MemBucket is an in-memory Bucket for tests.
type MemBucket struct {
	mu     sync.Mutex
	objs   map[string][]byte
	mod    map[string]time.Time
	PutErr error // returned by Put after reading half of the body, if set
}

// NewMemBucket returns an empty in-memory bucket.
func NewMemBucket() *MemBucket {
	return &MemBucket{objs: map[string][]byte{}, mod: map[string]time.Time{}}
}

func (m *MemBucket) Put(ctx context.Context, key string, r io.Reader, size int64, _ string) error {
	var buf []byte
	p := make([]byte, 32<<10)
	for {
		n, err := r.Read(p)
		buf = append(buf, p[:n]...)
		if m.PutErr != nil && len(buf) > 0 {
			return m.PutErr
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.objs[key] = buf
	m.mod[key] = time.Now()
	return nil
}

func (m *MemBucket) Get(_ context.Context, key string) (io.ReadCloser, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	b, ok := m.objs[key]
	if !ok {
		return nil, fmt.Errorf("backup: download %s: %w", key, ErrNoSuchKey)
	}
	return io.NopCloser(strings.NewReader(string(b))), nil
}

func (m *MemBucket) List(_ context.Context, prefix string) ([]Object, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Object
	for k, b := range m.objs {
		if strings.HasPrefix(k, prefix) {
			out = append(out, Object{Key: k, Size: int64(len(b)), LastModified: m.mod[k]})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out, nil
}

func (m *MemBucket) Delete(_ context.Context, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.objs, key)
	delete(m.mod, key)
	return nil
}

// Keys lists every key (tests).
func (m *MemBucket) Keys() []string {
	os, _ := m.List(context.Background(), "")
	var ks []string
	for _, o := range os {
		ks = append(ks, o.Key)
	}
	return ks
}

// SetModTime overrides an object's LastModified (tests).
func (m *MemBucket) SetModTime(key string, t time.Time) {
	m.mu.Lock()
	m.mod[key] = t
	m.mu.Unlock()
}
