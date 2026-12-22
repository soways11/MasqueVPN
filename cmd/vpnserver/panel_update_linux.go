package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/soways11/masquevpn/internal/version"
	"golang.org/x/mod/semver"
)

const previousDir = "/var/lib/masquevpn/previous"
const archiveName = "masquevpn-vps.tar.gz"
const releasesURL = "https://github.com/soways11/MasqueVPN/releases/download/"

var tagPattern = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+$`)

func releaseTag(tag string) bool {
	return tagPattern.MatchString(tag) && semver.IsValid(tag) && semver.Compare(tag, "v1.4.0") >= 0
}

func download(url string, limit int64) ([]byte, error) {
	cli := http.Client{Timeout: 2 * time.Minute, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" || len(via) > 6 {
			return errors.New("недопустимое перенаправление")
		}
		return nil
	}}
	r, e := cli.Get(url)
	if e != nil {
		return nil, e
	}
	defer r.Body.Close()
	if r.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GitHub: %s", r.Status)
	}
	b, e := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if e != nil {
		return nil, e
	}
	if int64(len(b)) > limit {
		return nil, errors.New("слишком большой файл")
	}
	return b, nil
}
func latestTag() (string, error) {
	b, e := download("https://api.github.com/repos/soways11/MasqueVPN/releases/latest", 2<<20)
	if e != nil {
		return "", e
	}
	var r struct {
		Tag string `json:"tag_name"`
	}
	if e = json.Unmarshal(b, &r); e != nil {
		return "", e
	}
	if !releaseTag(r.Tag) {
		return "", errors.New("нет совместимого выпуска")
	}
	return r.Tag, nil
}
func packagePaths() map[string]string {
	return map[string]string{"vpnserver-" + runtime.GOARCH: serverBin, "diag.sh": toolsDir + "/diag.sh", "uninstall.sh": toolsDir + "/uninstall.sh"}
}
func verifiedFiles(data, sums []byte) (map[string][]byte, error) {
	digest := fmt.Sprintf("%x  %s", sha256.Sum256(data), archiveName)
	if !strings.Contains("\n"+string(sums)+"\n", "\n"+digest+"\n") {
		return nil, errors.New("SHA256 архива не совпадает с SHA256SUMS")
	}
	z, e := gzip.NewReader(bytes.NewReader(data))
	if e != nil {
		return nil, e
	}
	defer z.Close()
	tr := tar.NewReader(io.LimitReader(z, 128<<20))
	files := map[string][]byte{}
	paths := packagePaths()
	for {
		h, e := tr.Next()
		if e == io.EOF {
			break
		}
		if e != nil {
			return nil, e
		}
		name, ok := strings.CutPrefix(h.Name, "masquevpn-vps/")
		if !ok {
			continue
		}
		dst, ok := paths[name]
		if !ok {
			continue
		}
		if h.Typeflag != tar.TypeReg || h.Size <= 0 || h.Size > 64<<20 || files[dst] != nil {
			return nil, errors.New("недопустимая запись в архиве")
		}
		b, e := io.ReadAll(tr)
		if e != nil {
			return nil, e
		}
		files[dst] = b
	}
	if len(files) != len(paths) {
		return nil, errors.New("неполный комплект файлов")
	}
	return files, nil
}
func (p *panel) updateMenu() error {
	n, e := p.choose("Обновление сервера", "Проверить версию на GitHub", "Обновить до последней версии", "Установить указанный выпуск от v1.4.0", "Вернуть предыдущую сборку панели и сервера")
	if e != nil || n == 0 {
		return e
	}
	files := map[string][]byte{}
	if n == 4 {
		for name, dst := range packagePaths() {
			raw, e := os.ReadFile(filepath.Join(previousDir, name))
			if e != nil {
				return errors.New("нет предыдущего комплекта. Он создаётся при обновлении из панели")
			}
			files[dst] = raw
		}
	} else {
		var tag string
		if n == 3 {
			tag, e = p.ask("Тег выпуска, например v1.4.0 ›")
		} else {
			tag, e = latestTag()
		}
		if e != nil {
			return e
		}
		if !releaseTag(tag) {
			return errors.New("нужен тег vX.Y.Z начиная с v1.4.0")
		}
		p.print("Установлена %s · GitHub %s", version.Version, tag)
		if n == 1 || n == 2 && semver.Compare(tag, "v"+version.Version) <= 0 {
			return nil
		}
		if e = p.confirm("Скачать сборку и проверить SHA256?"); e != nil {
			return e
		}
		base := releasesURL + tag + "/"
		sums, e := download(base+"SHA256SUMS", 1<<20)
		if e != nil {
			return e
		}
		data, e := download(base+archiveName, 96<<20)
		if e != nil {
			return e
		}
		files, e = verifiedFiles(data, sums)
		if e != nil {
			return e
		}
	}
	previous := map[string][]byte{}
	for name, path := range packagePaths() {
		raw, e := os.ReadFile(path)
		if e != nil {
			return e
		}
		previous[filepath.Join(previousDir, name)] = raw
	}
	if e = p.apply(files, false); e != nil {
		return e
	}
	p.print("Откройте панель заново для работы с новой версией.")
	for path, data := range previous {
		if e = atomicFile(path, data, 0600); e != nil {
			return fmt.Errorf("обновлено, не удалось сохранить предыдущую сборку: %w", e)
		}
	}
	return io.EOF
}
func (p *panel) uninstall() error {
	if e := p.confirm("Удалить службу, панель и исполняемые файлы? Конфигурация, ключи и копии останутся."); e != nil {
		return e
	}
	if e := p.show("sh", toolsDir+"/uninstall.sh"); e != nil {
		return e
	}
	return io.EOF
}
