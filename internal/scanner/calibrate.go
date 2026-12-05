package scanner

import (
	"context"
	"crypto/rand"
	"mime"
	"path"
	"strings"
	"sync"
)

type fingerprint struct {
	status      int
	contentType string
	size        int
	words       int
	lines       int
}

func fingerprintOf(r Result) fingerprint {
	return fingerprint{
		status:      r.Status,
		contentType: r.ContentType,
		size:        r.Size,
		words:       r.Words,
		lines:       r.Lines,
	}
}

func (f fingerprint) matches(r Result) bool {
	if f.status != r.Status || f.contentType != r.ContentType {
		return false
	}
	return f.size == r.Size || (f.words == r.Words && f.lines == r.Lines)
}

type shape struct {
	dir    string
	ext    string
	hidden bool
}

func shapeOf(p string) shape {
	p = strings.Trim(p, "/")
	base := path.Base(p)
	sh := shape{
		dir:    path.Dir(p),
		ext:    strings.ToLower(path.Ext(base)),
		hidden: strings.HasPrefix(base, "."),
	}

	if sh.hidden && strings.EqualFold(sh.ext, base) {
		sh.ext = ""
	}
	return sh
}

func (sh shape) probe() string {
	name := strings.ToLower(rand.Text())
	if sh.hidden {
		name = "." + name
	}
	name += sh.ext
	if sh.dir != "." {
		name = sh.dir + "/" + name
	}
	return name
}

type calibration struct {
	mu     sync.Mutex
	shapes map[shape]*shapeEntry
}

type shapeEntry struct {
	once sync.Once
	fp   *fingerprint
}

func newCalibration() *calibration {
	return &calibration{shapes: map[shape]*shapeEntry{}}
}

func (c *calibration) entry(key shape) *shapeEntry {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.shapes[key]
	if !ok {
		e = &shapeEntry{}
		c.shapes[key] = e
	}
	return e
}

func (s *Scanner) isSoft404(ctx context.Context, p string, r Result) bool {
	sh := shapeOf(p)

	e := s.cal.entry(sh)

	e.once.Do(func() {
		cr, err := s.fetch(ctx, s.cfg.BaseURL+"/"+sh.probe())
		if err == nil {
			fp := fingerprintOf(cr)
			e.fp = &fp
		}
	})

	return e.fp != nil && e.fp.matches(r)
}

var htmlExts = map[string]bool{
	"": true, ".html": true, ".htm": true, ".xhtml": true, ".shtml": true,
	".php": true, ".asp": true, ".aspx": true, ".jsp": true,
}

func contentTypeMismatch(p string, r Result) bool {
	if r.Status != 200 {
		return false
	}

	sh := shapeOf(p)
	expectsHTML := !sh.hidden && htmlExts[sh.ext]
	return !expectsHTML && r.ContentType == "text/html"
}

func mediaType(contentType string) string {
	mt, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		mt, _, _ = strings.Cut(contentType, ";")
	}
	return strings.ToLower(strings.TrimSpace(mt))
}
