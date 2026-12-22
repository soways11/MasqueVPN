package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/soways11/masquevpn/internal/config"
)

// replaceServerConfig проверяет временный файл перед атомарной заменой.
// Уникальные имена сохраняют обе копии при смене портов и IPv6 за одну установку.
func replaceServerConfig(path string, before, after []byte) (string, error) {
	save := func(pattern string, data []byte) (string, error) {
		f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+pattern)
		if err != nil {
			return "", err
		}
		_, err = f.Write(data)
		if err = errors.Join(err, f.Close()); err != nil {
			os.Remove(f.Name())
			return "", err
		}
		return f.Name(), nil
	}
	tmp, err := save(".new.*", after)
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp)
	if _, err := config.LoadServer(tmp); err != nil {
		return "", fmt.Errorf("проверка изменённого файла: %w", err)
	}
	current, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	if !bytes.Equal(current, before) {
		return "", errors.New("конфигурация изменилась во время правки")
	}
	backup, err := save(".bak.*", before)
	if err != nil {
		return "", err
	}
	if err := os.Rename(tmp, path); err != nil {
		return "", err
	}
	return backup, nil
}
