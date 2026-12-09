// Package update: new versions of the app, from the same server and over the same pinned connection as the
// profile (https://<profile host>/dl/). The server's manifest.json carries a block signed with the profile key
// (which never leaves the administrator's Mac): version, and size and SHA-256 of every package. A package is
// taken only if the signature holds, the version is newer than ours, and the file matches size and hash; so the
// download server (or anyone in between) cannot slip in another file or an old version.
package update

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"tunnelapp/internal/profile"
)

const Format = "vdtun-update/1"

type File struct {
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// Info: the signed part of the manifest.
type Info struct {
	Format    string          `json:"format"`
	Version   string          `json:"version"`
	Published int64           `json:"published"`
	Files     map[string]File `json:"files"`
}

type signed struct {
	Format  string `json:"format"`
	Payload string `json:"payload"`
	Sig     string `json:"sig"`
}

// Package names on the download page.
const (
	Android = "VD-TUN-android.apk"
	Windows = "VD-TUN-windows-x64.exe"
	Mac     = "VD-TUN-mac-arm64.zip"
)

// Verify reads manifest.json and returns its signed part.
func Verify(raw []byte, pk ed25519.PublicKey) (*Info, error) {
	var m struct {
		Signed *signed `json:"signed"`
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("update: %w", err)
	}
	if m.Signed == nil || m.Signed.Format != Format {
		return nil, errors.New("update: manifest not signed")
	}
	data, err := base64.StdEncoding.DecodeString(m.Signed.Payload)
	if err != nil {
		return nil, err
	}
	sig, err := base64.StdEncoding.DecodeString(m.Signed.Sig)
	if err != nil {
		return nil, err
	}
	if len(pk) != ed25519.PublicKeySize || !ed25519.Verify(pk, data, sig) {
		return nil, errors.New("update: bad signature")
	}
	var in Info
	if err := json.Unmarshal(data, &in); err != nil {
		return nil, err
	}
	if in.Format != Format || parse(in.Version) == nil {
		return nil, errors.New("update: bad manifest")
	}
	for _, f := range in.Files {
		if b, err := hex.DecodeString(f.SHA256); err != nil || len(b) != sha256.Size || f.Size <= 0 || f.Size > 1<<30 {
			return nil, errors.New("update: bad file entry")
		}
	}
	return &in, nil
}

func parse(v string) []int {
	var out []int
	for _, p := range strings.Split(v, ".") {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return nil
		}
		out = append(out, n)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// Newer: version a is later than b (dotted numbers; an unparsable one is never newer).
func Newer(a, b string) bool {
	x, y := parse(a), parse(b)
	if x == nil {
		return false
	}
	if y == nil {
		return true
	}
	for i := 0; i < len(x) || i < len(y); i++ {
		var p, q int
		if i < len(x) {
			p = x[i]
		}
		if i < len(y) {
			q = y[i]
		}
		if p != q {
			return p > q
		}
	}
	return false
}

// Base: the download folder next to the profile.
func Base(l profile.Link) (string, error) {
	u, err := url.Parse(l.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return "", errors.New("update: the profile address is not https")
	}
	return "https://" + u.Host + "/dl/", nil
}

// Source: where to look (the profile link) and which ways to try (nil: direct; then e.g. the app's own proxy).
type Source struct {
	Link    profile.Link
	PubKey  ed25519.PublicKey
	Proxies []*url.URL
}

func (s Source) get(ctx context.Context, name string, each func(*http.Response) error) error {
	base, err := Base(s.Link)
	if err != nil {
		return err
	}
	proxies := s.Proxies
	if len(proxies) == 0 {
		proxies = []*url.URL{nil}
	}
	var last error
	for _, px := range proxies {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, base+name, nil)
		req.Header.Set("User-Agent", "VD-TUN")
		resp, err := s.Link.HTTPClient(px).Do(req)
		if err != nil {
			last = err
			continue
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			last = fmt.Errorf("update server: %s", resp.Status)
			continue
		}
		err = each(resp)
		resp.Body.Close()
		if err == nil || ctx.Err() != nil {
			return err
		}
		last = err
	}
	return last
}

// Check fetches and verifies the manifest.
func (s Source) Check(ctx context.Context) (*Info, error) {
	var in *Info
	err := s.get(ctx, "manifest.json", func(r *http.Response) error {
		raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			return err
		}
		in, err = Verify(raw, s.PubKey)
		return err
	})
	return in, err
}

// Download writes the package to dst (through dst+".part"), checking size and hash; progress may be nil.
func (s Source) Download(ctx context.Context, in *Info, name, dst string, progress func(done, total int64)) error {
	f, ok := in.Files[name]
	if !ok {
		return fmt.Errorf("update: no %s in this version", name)
	}
	part := dst + ".part"
	defer os.Remove(part)
	err := s.get(ctx, name, func(r *http.Response) error {
		out, err := os.OpenFile(part, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		h := sha256.New()
		var done int64
		buf := make([]byte, 256<<10)
		last := time.Time{}
		for {
			n, rerr := r.Body.Read(buf)
			if n > 0 {
				done += int64(n)
				if done > f.Size {
					out.Close()
					return errors.New("update: file larger than announced")
				}
				h.Write(buf[:n])
				if _, err := out.Write(buf[:n]); err != nil {
					out.Close()
					return err
				}
				if progress != nil && time.Since(last) > 300*time.Millisecond {
					progress(done, f.Size)
					last = time.Now()
				}
			}
			if rerr == io.EOF {
				break
			}
			if rerr != nil {
				out.Close()
				return rerr
			}
		}
		if err := out.Close(); err != nil {
			return err
		}
		if done != f.Size || hex.EncodeToString(h.Sum(nil)) != strings.ToLower(f.SHA256) {
			return errors.New("update: the downloaded file does not match the signed manifest")
		}
		if progress != nil {
			progress(done, f.Size)
		}
		return nil
	})
	if err != nil {
		return err
	}
	os.Remove(dst)
	return os.Rename(part, dst)
}
