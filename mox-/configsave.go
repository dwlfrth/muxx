package mox

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"github.com/mjl-/sconf"

	"github.com/dwlfrth/muxx/config"
	"github.com/dwlfrth/muxx/mlog"
	"github.com/dwlfrth/muxx/moxio"
)

// todo future: write config parsing & writing code that can read a config and remembers the exact tokens including newlines and comments, and can write back a modified file. the goal is to be able to write a config file automatically (after changing fields through the ui), but not loose comments and whitespace, to still get useful diffs for storing the config in a version control system.

// DynamicSave changes the dynamic config: it calls modify with a copy of the
// current config, checks the result, writes it to disk and activates it. If modify
// returns an error, or raises a panic, nothing is changed.
//
// Modify can change all of its config, also what maps, slices and pointers refer
// to: other goroutines keep using the active config, without lock, so that is never
// changed, only replaced. Modify is called with the config lock held.
//
// Returns ErrConfig if the new configuration is not valid.
func (c *Config) DynamicSave(ctx context.Context, log mlog.Log, modify func(d *config.Dynamic) error) error {
	defer c.DynamicLockUnlock()()

	modified := copyConfig(c.Dynamic, true)
	if err := modify(&modified); err != nil {
		return err
	}
	// Without the derived fields: preparing sets them again, but not for a setting
	// that is now empty, e.g. a mailbox regexp.
	nd := copyConfig(modified, false)
	accDests, aliases, errs := prepareDynamicConfig(log, ConfigDynamicPath, c.Static, &nd)
	if len(errs) > 0 {
		errstrs := make([]string, len(errs))
		for i, err := range errs {
			errstrs[i] = err.Error()
		}
		return fmt.Errorf("%w: %s", ErrConfig, strings.Join(errstrs, "; "))
	}

	var b bytes.Buffer
	if err := sconf.Write(&b, nd); err != nil {
		// A value the file cannot hold, e.g. a description with a newline.
		return fmt.Errorf("%w: writing domains.conf: %v", ErrConfig, err)
	}
	buf := b.Bytes()
	// Read back what would be written: validation checks the values, the file is
	// text, and a ruleset header with a newline wrote a file that no longer loaded.
	if err := sconf.Parse(bytes.NewReader(buf), &config.Dynamic{}); err != nil {
		return fmt.Errorf("%w: domains.conf would not load after writing: %v", ErrConfig, err)
	}
	fi, err := writeDynamicFile(log, ConfigDynamicPath, buf)
	if err != nil {
		return fmt.Errorf("writing domains.conf: %w", err)
	}

	c.dynamicMtime = fi.ModTime()
	c.DynamicLastCheck = time.Now()
	c.Dynamic = nd
	c.AccountDestinationsLocked = accDests
	c.aliases = aliases

	c.allowACMEHosts(log, true)

	return nil
}

// copyConfig returns a deep copy of v, a type of package config. Fields that are not
// in the configuration file (sconf:"-") are derived from the others: they are
// copied only if derived is set, and then share values of types of other packages
// behind pointers and interfaces, e.g. regular expressions and keys.
func copyConfig[T any](v T, derived bool) T {
	return copyValue(reflect.ValueOf(&v).Elem(), derived).Interface().(T)
}

var configPkgPath = reflect.TypeFor[config.Dynamic]().PkgPath()

func copyValue(v reflect.Value, derived bool) reflect.Value {
	t := v.Type()
	nv := reflect.New(t).Elem()
	switch t.Kind() {
	case reflect.Struct:
		if t.PkgPath() != configPkgPath && t.Name() != "" {
			return v
		}
		for i := range t.NumField() {
			if derived || t.Field(i).Tag.Get("sconf") != "-" {
				nv.Field(i).Set(copyValue(v.Field(i), derived))
			}
		}
	case reflect.Pointer:
		if v.IsNil() || t.Elem().PkgPath() != configPkgPath {
			return v
		}
		nv.Set(reflect.New(t.Elem()))
		nv.Elem().Set(copyValue(v.Elem(), derived))
	case reflect.Map:
		if v.IsNil() {
			return v
		}
		nv.Set(reflect.MakeMapWithSize(t, v.Len()))
		for it := v.MapRange(); it.Next(); {
			nv.SetMapIndex(it.Key(), copyValue(it.Value(), derived))
		}
	case reflect.Slice:
		if v.IsNil() {
			return v
		}
		nv.Set(reflect.MakeSlice(t, v.Len(), v.Len()))
		for i := range v.Len() {
			nv.Index(i).Set(copyValue(v.Index(i), derived))
		}
	default:
		return v
	}
	return nv
}

// writeDynamicFile writes buf to path through a temporary file renamed over it,
// so a failed write, e.g. on a full disk, leaves the old file whole: writing in
// place left a mix of old and new. If path is a symlink, no temporary file can be
// made next to it, or path cannot be replaced, e.g. a file mounted into a
// container by itself, it writes in place.
func writeDynamicFile(log mlog.Log, path string, buf []byte) (os.FileInfo, error) {
	ofi, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("stat domains.conf: %v", err)
	}
	dir := filepath.Dir(path)
	if lfi, err := os.Lstat(path); err == nil && lfi.Mode()&os.ModeSymlink != 0 {
		// A rename would replace the link, not the file it points to.
	} else if f, err := os.CreateTemp(dir, ".domains.conf-*"); err != nil {
		log.Debugx("creating temporary file for domains.conf, writing in place", err)
	} else {
		tmp := f.Name()
		err := f.Chmod(ofi.Mode().Perm())
		if err == nil {
			_, err = f.Write(buf)
		}
		if err == nil {
			err = f.Sync()
		}
		if xerr := f.Close(); err == nil {
			err = xerr
		}
		if err != nil {
			// Not in place either: a write that failed here, would fail there too.
			rerr := os.Remove(tmp)
			log.Check(rerr, "removing temporary file for domains.conf")
			return nil, fmt.Errorf("write domains.conf: %v", err)
		}
		if err := os.Rename(tmp, path); err != nil {
			log.Debugx("replacing domains.conf, writing in place", err)
			rerr := os.Remove(tmp)
			log.Check(rerr, "removing temporary file for domains.conf")
		} else {
			if err := moxio.SyncDir(log, dir); err != nil {
				return nil, fmt.Errorf("sync dir of domains.conf after write: %v", err)
			}
			return os.Stat(path)
		}
	}

	f, err := os.OpenFile(path, os.O_WRONLY, 0660)
	if err != nil {
		return nil, err
	}
	defer func() {
		if f != nil {
			err := f.Close()
			log.Check(err, "closing file after error")
		}
	}()
	if _, err := f.Write(buf); err != nil {
		return nil, fmt.Errorf("write domains.conf: %v", err)
	}
	if err := f.Truncate(int64(len(buf))); err != nil {
		return nil, fmt.Errorf("truncate domains.conf after write: %v", err)
	}
	if err := f.Sync(); err != nil {
		return nil, fmt.Errorf("sync domains.conf after write: %v", err)
	}
	if err := moxio.SyncDir(log, dir); err != nil {
		return nil, fmt.Errorf("sync dir of domains.conf after write: %v", err)
	}
	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat after writing domains.conf: %v", err)
	}
	err = f.Close()
	f = nil
	if err != nil {
		return nil, fmt.Errorf("close written domains.conf: %v", err)
	}
	return fi, nil
}
