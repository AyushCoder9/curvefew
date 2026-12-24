package rehearse

import (
	"io/fs"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/AyushCoder9/curvefew/internal/nginx"
)

// Where servers keep their files. A copy of such a folder in a repository has the same layout.
var homes = []string{"/etc/nginx/", "/usr/local/nginx/conf/", "/usr/local/etc/nginx/", "/opt/homebrew/etc/nginx/", "/etc/ssh/", "/etc/caddy/"}

const maxIncluded = 64

// inside turns the pattern of an include line into one relative to the config's own folder.
func inside(pattern string) (string, bool) {
	for _, h := range homes {
		pattern = strings.TrimPrefix(pattern, h)
	}
	pattern = path.Clean(pattern)
	return pattern, !path.IsAbs(pattern) && pattern != ".." && !strings.HasPrefix(pattern, "../")
}

// From finds included files in a folder tree. Links that lead out of the folder are refused by os.Root, so
// a config in a pull request cannot make Curvefew read anything else.
func From(dir string) nginx.Include {
	return Pick(func(pattern string) (names []string, err error) {
		root, err := os.OpenRoot(dir)
		if err != nil {
			return nil, err
		}
		defer root.Close()
		return fs.Glob(root.FS(), pattern)
	}, func(name string) (string, error) {
		root, err := os.OpenRoot(dir)
		if err != nil {
			return "", err
		}
		defer root.Close()
		if st, err := root.Stat(name); err != nil || !st.Mode().IsRegular() || st.Size() > nginx.MaxFile {
			return "", fs.ErrNotExist
		}
		b, err := root.ReadFile(name)
		return string(b), err
	})
}

// Pick finds included files with any way of listing and reading.
func Pick(list func(pattern string) ([]string, error), read func(name string) (string, error)) nginx.Include {
	return func(pattern string) ([]nginx.File, error) {
		p, ok := inside(pattern)
		if !ok {
			return nil, nil
		}
		names, err := list(p)
		if err != nil {
			return nil, err
		}
		slices.Sort(names)
		var out []nginx.File
		for _, n := range names[:min(len(names), maxIncluded)] {
			if t, err := read(n); err == nil {
				out = append(out, nginx.File{Name: n, Text: t})
			}
		}
		return out, nil
	}
}

var includes = regexp.MustCompile(`(?im)^[ \t]*(?:include|import)[ \t]+"?([^\s;"]+)`)

// Parts returns every file a config includes, directly or not.
func Parts(text string, include nginx.Include) []nginx.File {
	var out []nginx.File
	seen := map[string]bool{}
	var walk func(string)
	walk = func(text string) {
		for _, m := range includes.FindAllStringSubmatch(text, maxIncluded) {
			files, err := include(m[1])
			if err != nil {
				continue
			}
			for _, f := range files {
				if !seen[f.Name] && len(out) < maxIncluded {
					seen[f.Name] = true
					out = append(out, f)
					walk(f.Text)
				}
			}
		}
	}
	walk(text)
	return out
}
