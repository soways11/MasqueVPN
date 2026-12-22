package clients

import (
	"path/filepath"
	"testing"
	"time"
)

func TestExpiryRotationAndDailyUsage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "clients")
	reg, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	expires := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	c, err := reg.Add(Client{Name: "a", Expires: &expires})
	if err != nil {
		t.Fatal(err)
	}
	acc, err := NewAccountant(path+".usage", reg)
	if err != nil {
		t.Fatal(err)
	}
	now := expires.Add(-time.Second)
	acc.now = func() time.Time { return now }
	if err = acc.Admit(c.ID, 0); err != nil {
		t.Fatal(err)
	}
	acc.Account(c.ID, 50)
	now = expires
	if err = acc.Admit(c.ID, 0); err == nil {
		t.Fatal("expired client")
	}
	acc.Account(c.ID, 10)
	acc.Reset(c.ID)
	if err = acc.Save(); err != nil {
		t.Fatal(err)
	}
	saved, err := NewAccountant(path+".usage", reg)
	if err != nil {
		t.Fatal(err)
	}
	if d := saved.Daily(); d["2025-12-31"] != 50 || d["2026-01-01"] != 10 {
		t.Fatal(d)
	}
	now = now.AddDate(0, 0, 62)
	acc.Account(c.ID, 1)
	if len(acc.Daily()) != 1 {
		t.Fatal("retention")
	}
	editor, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = editor.Update(c.ID, func(x *Client) error { k, e := NewKey(); x.Key = k; return e }); err != nil {
		t.Fatal(err)
	}
	ids, err := reg.Reload()
	if err != nil || len(ids) != 1 || ids[0] != c.ID {
		t.Fatal(ids, err)
	}
	if ids, err = reg.Reload(); err != nil || len(ids) != 0 {
		t.Fatal(ids, err)
	}
}
