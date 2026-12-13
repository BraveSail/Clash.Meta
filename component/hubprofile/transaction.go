package hubprofile

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/metacubex/mihomo/component/mesh"
)

type version struct {
	ETag                string
	Revision            int64
	Source, Raw, Merged [32]byte
}

type savedProfile struct{ YAML, Info []byte }

func atomicSave(name string, b []byte) error {
	if b == nil {
		err := os.Remove(name)
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if err := os.MkdirAll(filepath.Dir(name), 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(name), ".profile-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(b)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), name)
}

func readSaved(path string) ([]byte, error) {
	data, e := os.ReadFile(path)
	if os.IsNotExist(e) {
		return nil, nil
	}
	return data, e
}

func rollback(file string) error {
	data, e := readSaved(file + ".pending")
	if e != nil || data == nil {
		return e
	}
	var old savedProfile
	if e = json.Unmarshal(data, &old); e != nil {
		return e
	}
	if e = atomicSave(file, old.YAML); e != nil {
		return e
	}
	if e = atomicSave(file+".version", old.Info); e != nil {
		return e
	}
	return atomicSave(file+".pending", nil)
}

func (c *Client) source() [32]byte {
	return sha256.Sum256([]byte(c.config.ID + "\x00" + c.config.URL))
}

func (c *Client) restore() error {
	file := c.config.filePath()
	if e := rollback(file); e != nil {
		return e
	}
	data, e := readSaved(file)
	if e != nil || len(data) == 0 {
		return e
	}
	if len(data) > maxProfileLen {
		return errors.New("profile: cache too large")
	}
	meta, e := readSaved(file + ".version")
	if e != nil {
		return e
	}
	var v version
	if meta != nil && (json.Unmarshal(meta, &v) != nil || v.Source != c.source() || v.Merged != sha256.Sum256(data)) {
		return errors.New("profile: invalid last-good snapshot")
	}
	if _, err := os.Stat(file + ".revoked"); !os.IsNotExist(err) {
		return errors.New("profile: authorization revoked")
	}
	if c.staged != nil {
		if err := c.staged(data, nil); err != nil {
			return err
		}
	} else if c.apply != nil {
		if err := c.apply(data); err != nil {
			return err
		}
	}
	c.digest, c.revision, c.applied = v.Raw, v.Revision, true
	c.mu.Lock()
	c.etag = v.ETag
	c.mu.Unlock()
	if r := mesh.Running(); r != nil {
		r.NoteChannelRoute("disk")
		etag := v.ETag
		if etag == "" {
			etag = "last-good"
		}
		r.NoteApply(etag)
	}
	return nil
}

func (c *Client) install(body []byte, etag string, rev int64, changed bool) error {
	merged := c.merge(body)
	save := func() error {
		if c.lifetime != nil && c.lifetime.Err() != nil {
			return c.lifetime.Err()
		}
		if c.config.MemoryOnly {
			return nil
		}
		meta := version{etag, rev, c.source(), sha256.Sum256(body), sha256.Sum256(merged)}
		return c.persist(merged, meta)
	}
	if changed && c.staged != nil {
		return c.staged(merged, save)
	}
	if !changed || c.apply == nil {
		return save()
	}
	if c.config.MemoryOnly {
		return c.apply(merged)
	}
	return c.installLegacy(merged, save)
}

func (c *Client) installLegacy(merged []byte, save func() error) error {
	file := c.config.filePath()
	if err := rollback(file); err != nil {
		return err
	}
	old, err := readSaved(file)
	if err != nil {
		return err
	}
	if err = c.apply(merged); err != nil {
		return err
	}
	if err = save(); err != nil && len(old) > 0 {
		err = errors.Join(err, c.apply(old))
	}
	return err
}

func (c *Client) persist(merged []byte, meta version) (err error) {
	file := c.config.filePath()
	if err = rollback(file); err != nil {
		return err
	}
	var old savedProfile
	if old.YAML, err = readSaved(file); err != nil {
		return err
	}
	if old.Info, err = readSaved(file + ".version"); err != nil {
		return err
	}
	before, _ := json.Marshal(old)
	if err = atomicSave(file+".pending", before); err != nil {
		return err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, rollback(file))
		}
	}()
	info, _ := json.Marshal(meta)
	if err = atomicSave(file+".version", info); err != nil {
		return err
	}
	if err = atomicSave(file, merged); err != nil {
		return err
	}
	if err = atomicSave(file+".revoked", nil); err != nil {
		return err
	}
	return atomicSave(file+".pending", nil)
}
