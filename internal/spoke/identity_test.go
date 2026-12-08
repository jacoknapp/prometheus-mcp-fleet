// Copyright The prometheus-mcp-fleet Authors.
// SPDX-License-Identifier: Apache-2.0

package spoke

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jacoknapp/prometheus-mcp-fleet/internal/config"
	"github.com/jacoknapp/prometheus-mcp-fleet/internal/kube"
)

// TestRenewalAt pins the daily cap and the midpoint fallback for short leaves.
func TestRenewalAt(t *testing.T) {
	t.Parallel()

	issued := time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name string
		id   *Identity
		want time.Time
	}{
		{"week-long lease", &Identity{Leaf: &x509.Certificate{NotBefore: issued, NotAfter: issued.Add(7 * 24 * time.Hour)}}, issued.Add(24 * time.Hour)},
		{"legacy two-week lease", &Identity{Leaf: &x509.Certificate{NotBefore: issued, NotAfter: issued.Add(14 * 24 * time.Hour)}}, issued.Add(24 * time.Hour)},
		{"short lease", &Identity{Leaf: &x509.Certificate{NotBefore: issued, NotAfter: issued.Add(8 * time.Hour)}}, issued.Add(4 * time.Hour)},
		{"missing identity", nil, time.Time{}},
		{"missing leaf", &Identity{}, time.Time{}},
		{"inverted validity", &Identity{Leaf: &x509.Certificate{NotBefore: issued, NotAfter: issued.Add(-time.Hour)}}, time.Time{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := tc.id.renewalAt(); !got.Equal(tc.want) {
				t.Fatalf("renewalAt = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestExpired pins the check establishIdentity uses to decide whether a stored
// certificate is worth loading at all.
func TestExpired(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 8, 30, 12, 0, 0, 0, time.UTC)
	tests := []struct {
		name string
		id   *Identity
		want bool
	}{
		{name: "no identity", id: nil, want: true},
		{name: "no parsed certificate", id: &Identity{}, want: true},
		{
			name: "still valid",
			id:   &Identity{Leaf: &x509.Certificate{NotAfter: now.Add(time.Second)}},
			want: false,
		},
		{
			name: "exactly at notAfter is not yet expired",
			id:   &Identity{Leaf: &x509.Certificate{NotAfter: now}},
			want: false,
		},
		{
			name: "a second past notAfter",
			id:   &Identity{Leaf: &x509.Certificate{NotAfter: now.Add(-time.Second)}},
			want: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := tc.id.Expired(now); got != tc.want {
				t.Errorf("Expired(%s) = %v, want %v", now, got, tc.want)
			}
		})
	}
}

// TestNewIdentityStoreResolvesTheBackend covers every posture in
// docs/spoke-enrollment.md, including "auto", which is what makes one binary
// work both in a cluster and on a laptop.
//
// It is not parallel: it replaces the in-cluster detector, which is a package
// boundary rather than a parameter, following internal/ca.
func TestNewIdentityStoreResolvesTheBackend(t *testing.T) {
	original := spokeInCluster
	t.Cleanup(func() { spokeInCluster = original })

	_, client := newFakeAPIServer(t)
	inCluster := func() (*kube.Client, error) { return client, nil }
	notInCluster := func() (*kube.Client, error) {
		return nil, errors.New("kube: no projected service account: " + kube.ErrNotInCluster.Error())
	}

	tests := []struct {
		name      string
		backend   string
		detector  func() (*kube.Client, error)
		wantDescr string
		wantErr   string
	}{
		{
			name: "auto in a cluster picks the Secret", backend: config.IdentityBackendAuto,
			detector: inCluster, wantDescr: "secret " + testNamespace + "/pmf-spoke-identity",
		},
		{
			name: "auto on a laptop falls back to files", backend: config.IdentityBackendAuto,
			detector: notInCluster, wantDescr: "files in /var/lib/pmf",
		},
		{
			name: "an explicit Secret backend", backend: config.IdentityBackendSecret,
			detector: inCluster, wantDescr: "secret " + testNamespace + "/pmf-spoke-identity",
		},
		{
			// This is the misconfiguration an operator hits by setting the
			// backend explicitly and then running outside a cluster, and it
			// must fail loudly rather than silently downgrading to files.
			name: "an explicit Secret backend outside a cluster", backend: config.IdentityBackendSecret,
			detector: notInCluster, wantErr: `identity backend "secret"`,
		},
		{
			name: "files", backend: config.IdentityBackendFile,
			detector: notInCluster, wantDescr: "files in /var/lib/pmf",
		},
		{
			name: "memory", backend: config.IdentityBackendMemory,
			detector: notInCluster, wantDescr: "memory (not persisted)",
		},
		{
			name: "anything else", backend: "vault",
			detector: notInCluster, wantErr: `identity backend "vault" is not supported`,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			spokeInCluster = tc.detector
			store, err := newIdentityStore(&config.Spoke{
				IdentityBackend:    tc.backend,
				IdentitySecretName: "pmf-spoke-identity",
				DataDir:            "/var/lib/pmf",
			}, quiet())

			if tc.wantErr != "" {
				errContains(t, err, tc.wantErr)
				if store != nil {
					t.Error("a failed backend resolution still returned a store")
				}
				return
			}
			if err != nil {
				t.Fatalf("newIdentityStore: %v", err)
			}
			if got := store.Describe(); got != tc.wantDescr {
				t.Errorf("Describe() = %q, want %q", got, tc.wantDescr)
			}
		})
	}
}

// TestSecretStoreRoundTrip drives the Secret backend against a real
// kube.Client and a real API server: create on first write, compare-and-swap
// update on the second, and read back what a restart would see.
func TestSecretStoreRoundTrip(t *testing.T) {
	t.Parallel()

	api, client := newFakeAPIServer(t)
	store := &secretIdentityStore{client: client, name: "pmf-spoke-identity"}

	if _, _, _, err := store.Load(t.Context()); !errors.Is(err, ErrNoIdentity) {
		t.Fatalf("Load before enrollment = %v, want ErrNoIdentity", err)
	}
	if err := store.Save(t.Context(), []byte("key-1"), []byte("cert-1"), []byte("ca-1")); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if err := store.Save(t.Context(), []byte("key-2"), []byte("cert-2"), []byte("ca-2")); err != nil {
		t.Fatalf("Save again: %v", err)
	}

	key, cert, ca, err := store.Load(t.Context())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if string(key) != "key-2" || string(cert) != "cert-2" || string(ca) != "ca-2" {
		t.Errorf("Load = (%s, %s, %s), want the second write", key, cert, ca)
	}
	creates, updates := api.counts()
	if creates != 1 || updates != 1 {
		t.Errorf("creates=%d updates=%d, want one of each: the second Save must "+
			"update the existing Secret, not recreate it", creates, updates)
	}
}

// TestSecretStoreTreatsAHalfWrittenSecretAsNoIdentity covers the Secret that
// exists but carries no usable material — a hand-created placeholder, or a
// write that lost the key. Loading it would produce a confusing TLS error
// later; treating it as "not enrolled yet" produces a new certificate.
func TestSecretStoreTreatsAHalfWrittenSecretAsNoIdentity(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		data map[string][]byte
	}{
		{name: "empty", data: map[string][]byte{}},
		{name: "certificate but no key", data: map[string][]byte{keyClientCert: []byte("c")}},
		{name: "key but no certificate", data: map[string][]byte{keyClientKey: []byte("k")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := newFakeAPIServer(t)
			api.seed("pmf-spoke-identity", tc.data)
			store := &secretIdentityStore{client: client, name: "pmf-spoke-identity"}

			if _, _, _, err := store.Load(t.Context()); !errors.Is(err, ErrNoIdentity) {
				t.Errorf("Load = %v, want ErrNoIdentity", err)
			}
		})
	}
}

// TestSecretStoreRetriesTheCreateRace pins the rolling-update overlap: two
// processes both see no Secret, both create, one loses. The loser must re-read
// and update rather than fail, or a rollout leaves a spoke with an identity it
// never persisted.
func TestSecretStoreRetriesTheCreateRace(t *testing.T) {
	t.Parallel()

	api, client := newFakeAPIServer(t)
	store := &secretIdentityStore{client: client, name: "pmf-spoke-identity"}
	// The create is refused exactly once, as though another replica won it,
	// and the object it "created" is already there to be read back.
	api.seed("pmf-spoke-identity", map[string][]byte{keyClientKey: []byte("theirs")})
	api.failCreate = &apiFailure{status: http.StatusConflict, reason: "AlreadyExists", once: true}
	api.failGet = &apiFailure{status: http.StatusNotFound, reason: "NotFound", once: true}

	if err := store.Save(t.Context(), []byte("mine"), []byte("cert"), []byte("ca")); err != nil {
		t.Fatalf("Save through the create race: %v", err)
	}
	if got := string(api.stored("pmf-spoke-identity")[keyClientKey]); got != "mine" {
		t.Errorf("stored key = %q, want the retry to have written through", got)
	}
	if creates, updates := api.counts(); creates != 1 || updates != 1 {
		t.Errorf("creates=%d updates=%d, want the losing create to become an update", creates, updates)
	}
}

// TestSecretStoreSurfacesAPIFailures. Every one of these is an RBAC or
// connectivity problem an operator has to fix, so none of them may be
// swallowed into "no identity" and silently re-enrolled.
func TestSecretStoreSurfacesAPIFailures(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		arrange func(*fakeAPIServer)
		load    bool
		wantIs  error
		wantMsg string
	}{
		{
			name:    "a forbidden read",
			arrange: func(f *fakeAPIServer) { f.failGet = &apiFailure{status: http.StatusForbidden, reason: "Forbidden"} },
			load:    true, wantIs: kube.ErrForbidden, wantMsg: "read identity secret",
		},
		{
			name:    "a forbidden read while saving",
			arrange: func(f *fakeAPIServer) { f.failGet = &apiFailure{status: http.StatusForbidden, reason: "Forbidden"} },
			wantIs:  kube.ErrForbidden, wantMsg: "read identity secret",
		},
		{
			name: "a refused create",
			arrange: func(f *fakeAPIServer) {
				f.failCreate = &apiFailure{status: http.StatusForbidden, reason: "Forbidden"}
			},
			wantIs: kube.ErrForbidden, wantMsg: "create identity secret",
		},
		{
			name: "a refused update",
			arrange: func(f *fakeAPIServer) {
				f.seed("pmf-spoke-identity", map[string][]byte{keyClientKey: []byte("k")})
				f.failUpdate = &apiFailure{status: http.StatusForbidden, reason: "Forbidden"}
			},
			wantIs: kube.ErrForbidden, wantMsg: "update identity secret",
		},
		{
			name: "a lost compare-and-swap",
			arrange: func(f *fakeAPIServer) {
				f.seed("pmf-spoke-identity", map[string][]byte{keyClientKey: []byte("k")})
				f.failUpdate = &apiFailure{status: http.StatusConflict, reason: "Conflict"}
			},
			wantIs: kube.ErrConflict, wantMsg: "update identity secret",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			api, client := newFakeAPIServer(t)
			tc.arrange(api)
			store := &secretIdentityStore{client: client, name: "pmf-spoke-identity"}

			var err error
			if tc.load {
				_, _, _, err = store.Load(t.Context())
			} else {
				err = store.Save(t.Context(), []byte("k"), []byte("c"), []byte("a"))
			}
			if errors.Is(err, ErrNoIdentity) {
				t.Fatalf("%v was reported as ErrNoIdentity, which would re-enroll over a "+
					"cluster problem and burn a token doing it", err)
			}
			if !errors.Is(err, tc.wantIs) {
				t.Errorf("error = %v, want it to wrap %v", err, tc.wantIs)
			}
			errContains(t, err, tc.wantMsg)
		})
	}
}

// TestFileStoreRoundTrip is the development and outside-Kubernetes posture.
func TestFileStoreRoundTrip(t *testing.T) {
	t.Parallel()

	dir := filepath.Join(t.TempDir(), "nested", "data")
	store := &fileIdentityStore{dir: dir}

	if got := store.Describe(); got != "files in "+dir {
		t.Errorf("Describe() = %q", got)
	}
	if _, _, _, err := store.Load(t.Context()); !errors.Is(err, ErrNoIdentity) {
		t.Fatalf("Load on an empty directory = %v, want ErrNoIdentity", err)
	}
	if err := store.Save(t.Context(), []byte("key"), []byte("cert"), []byte("ca")); err != nil {
		t.Fatalf("Save: %v", err)
	}

	key, cert, ca, err := store.Load(t.Context())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if string(key) != "key" || string(cert) != "cert" || string(ca) != "ca" {
		t.Errorf("Load = (%s, %s, %s), want what was saved", key, cert, ca)
	}
	info, err := os.Stat(filepath.Join(dir, identityFile))
	if err != nil {
		t.Fatalf("stat stored identity: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Errorf("identity file permissions = %#o, want 0600", got)
	}
	assertNoIdentityTemp(t, dir)
}

// TestFileStoreSaveSkipsEmptyMaterial. A hub that returned no CA bundle must
// not cause an empty ca.crt to overwrite a good one.
func TestFileStoreSaveSkipsEmptyMaterial(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	store := &fileIdentityStore{dir: dir}
	if err := store.Save(t.Context(), []byte("key"), []byte("cert"), []byte("good-ca")); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if err := store.Save(t.Context(), []byte("key2"), []byte("cert2"), nil); err != nil {
		t.Fatalf("Save without a CA bundle: %v", err)
	}
	_, _, ca, err := store.Load(t.Context())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if string(ca) != "good-ca" {
		t.Errorf("stored CA = %q, want the previous bundle left intact", ca)
	}
}

func TestFileStoreMigratesLegacyIdentity(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	ca := newTestCA(t)
	previous := ca.newIdentity(t, "cluster")
	next := ca.newIdentity(t, "cluster")
	writeLegacyFileIdentity(t, dir, previous)

	store := &fileIdentityStore{dir: dir}
	assertStoredFileIdentity(t, store, previous)
	if _, err := os.Stat(filepath.Join(dir, identityFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("legacy load changed the on-disk format: %v", err)
	}
	if err := store.Save(t.Context(), next.KeyPEM, next.CertPEM, nil); err != nil {
		t.Fatalf("migrate legacy identity: %v", err)
	}
	assertStoredFileIdentity(t, &fileIdentityStore{dir: dir}, next)
}

func TestFileStoreRejectsDamagedCommittedIdentity(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		content string
		wantErr string
	}{
		{name: "corrupt", content: "broken JSON", wantErr: "decode identity file"},
		{name: "incomplete", content: `{"tls.key":"a2V5"}`, wantErr: "missing its key or certificate"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			writeFile(t, dir, keyClientKey, "legacy-key")
			writeFile(t, dir, keyClientCert, "legacy-cert")
			writeFile(t, dir, identityFile, tc.content)

			store := &fileIdentityStore{dir: dir}
			_, _, _, err := store.Load(t.Context())
			if errors.Is(err, ErrNoIdentity) {
				t.Fatalf("damaged identity treated as absent: %v", err)
			}
			errContains(t, err, tc.wantErr)
			errContains(t, store.Save(t.Context(), []byte("k"), []byte("c"), nil), tc.wantErr)
		})
	}
}

// TestFileStoreSurfacesFilesystemFailures. A read that fails for a reason
// other than "not there" is not "not enrolled": re-enrolling would burn a
// single-use token over a mount problem.
func TestFileStoreSurfacesFilesystemFailures(t *testing.T) {
	t.Parallel()

	t.Run("loading", func(t *testing.T) {
		t.Parallel()
		for _, unreadable := range []string{identityFile, keyClientKey, keyClientCert, keyCABundle} {
			t.Run(unreadable, func(t *testing.T) {
				t.Parallel()
				dir := t.TempDir()
				// Everything before the unreadable entry has to be present, or
				// Load stops early for a different reason.
				for _, name := range []string{keyClientKey, keyClientCert, keyCABundle, identityFile} {
					if name == unreadable {
						mkdir(t, dir, name)
						break
					}
					writeFile(t, dir, name, "material")
				}
				_, _, _, err := (&fileIdentityStore{dir: dir}).Load(t.Context())
				if errors.Is(err, ErrNoIdentity) || err == nil {
					t.Fatalf("Load = %v, want the filesystem error surfaced", err)
				}
				errContains(t, err, "is a directory")
			})
		}
	})

	t.Run("saving without a key", func(t *testing.T) {
		t.Parallel()
		store := &fileIdentityStore{dir: t.TempDir()}
		errContains(t, store.Save(t.Context(), nil, []byte("c"), []byte("a")), "without its key")
	})

	t.Run("creating the data directory", func(t *testing.T) {
		t.Parallel()
		base := t.TempDir()
		writeFile(t, base, "blocked", "not a directory")
		store := &fileIdentityStore{dir: filepath.Join(base, "blocked", "data")}
		errContains(t, store.Save(t.Context(), []byte("k"), []byte("c"), []byte("a")), "create data dir")
	})

	t.Run("committing the rename", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		// A directory at the target lets the write succeed before the rename fails.
		mkdir(t, dir, identityFile)
		store := &fileIdentityStore{dir: dir}
		errContains(t, store.Save(t.Context(), []byte("k"), []byte("c"), []byte("a")), "commit identity file")
		assertNoIdentityTemp(t, dir)
	})
}

// Failures before rename leave the previous identity usable after restart.
// A directory fsync failure is reported even though the complete replacement
// is already visible to a reader.
func TestFileStoreSaveFailureKeepsACompleteIdentity(t *testing.T) {
	boom := errors.New("injected filesystem failure")
	previous := newTestCA(t).newIdentity(t, "cluster")
	next := newTestCA(t).newIdentity(t, "cluster")
	openDir, createTemp, rename := identityOpenDir, identityCreateTemp, identityRename
	for _, stage := range []string{"open directory", "create", "write", "sync", "close", "rename", "rename during migration", "sync directory"} {
		t.Run(stage, func(t *testing.T) {
			dir := t.TempDir()
			store := &fileIdentityStore{dir: dir}
			if stage == "rename during migration" {
				writeLegacyFileIdentity(t, dir, previous)
			} else if err := store.Save(t.Context(), previous.KeyPEM, previous.CertPEM, previous.CABundle); err != nil {
				t.Fatalf("save initial identity: %v", err)
			}
			t.Cleanup(func() {
				identityOpenDir, identityCreateTemp, identityRename = openDir, createTemp, rename
			})
			want := previous
			switch stage {
			case "open directory":
				identityOpenDir = func(string) (identitySyncFile, error) { return nil, boom }
			case "create":
				identityCreateTemp = func(string, string) (identityTempFile, error) { return nil, boom }
			case "rename", "rename during migration":
				identityRename = func(string, string) error { return boom }
			case "sync directory":
				identityOpenDir = func(dir string) (identitySyncFile, error) {
					file, err := os.Open(dir)
					return &faultIdentityFile{File: file, fail: "sync", err: boom}, err
				}
				want = next
			default:
				identityCreateTemp = func(dir, pattern string) (identityTempFile, error) {
					file, err := os.CreateTemp(dir, pattern)
					return &faultIdentityFile{File: file, fail: stage, err: boom}, err
				}
			}

			if err := store.Save(t.Context(), next.KeyPEM, next.CertPEM, next.CABundle); !errors.Is(err, boom) {
				t.Fatalf("Save = %v, want wrapped injected error", err)
			}
			assertNoIdentityTemp(t, dir)
			assertStoredFileIdentity(t, &fileIdentityStore{dir: dir}, want)

			identityOpenDir, identityCreateTemp, identityRename = openDir, createTemp, rename
			if err := store.Save(t.Context(), next.KeyPEM, next.CertPEM, next.CABundle); err != nil {
				t.Fatalf("retry save: %v", err)
			}
			assertStoredFileIdentity(t, &fileIdentityStore{dir: dir}, next)
		})
	}
}

func TestFileStoreConcurrentReplacements(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	first := newTestCA(t).newIdentity(t, "cluster")
	second := newTestCA(t).newIdentity(t, "cluster")
	before := &fileIdentityStore{dir: dir}
	if err := before.Save(t.Context(), first.KeyPEM, first.CertPEM, first.CABundle); err != nil {
		t.Fatalf("save initial identity: %v", err)
	}

	var writers sync.WaitGroup
	for _, id := range []*Identity{first, second} {
		writers.Go(func() {
			store := &fileIdentityStore{dir: dir}
			for range 12 {
				if err := store.Save(t.Context(), id.KeyPEM, id.CertPEM, id.CABundle); err != nil {
					t.Errorf("replace identity: %v", err)
					return
				}
			}
		})
	}
	for range 24 {
		key, cert, ca, err := before.Load(t.Context())
		if err != nil {
			t.Errorf("concurrent load: %v", err)
			break
		}
		if !matchesFileIdentity(key, cert, ca, first) && !matchesFileIdentity(key, cert, ca, second) {
			t.Error("read a mix of concurrently saved identities")
			break
		}
	}
	writers.Wait()
	assertNoIdentityTemp(t, dir)
}

type faultIdentityFile struct {
	*os.File
	fail string
	err  error
}

func (f *faultIdentityFile) Write(p []byte) (int, error) {
	if f.fail == "write" {
		n, err := f.File.Write(p[:len(p)/2])
		if err != nil {
			return n, err
		}
		return n, f.err
	}
	return f.File.Write(p)
}

func (f *faultIdentityFile) Sync() error {
	if f.fail == "sync" {
		return f.err
	}
	return f.File.Sync()
}

func (f *faultIdentityFile) Close() error {
	err := f.File.Close()
	if f.fail == "close" {
		return f.err
	}
	return err
}

func assertStoredFileIdentity(t *testing.T, store *fileIdentityStore, want *Identity) {
	t.Helper()
	key, cert, ca, err := store.Load(t.Context())
	if err != nil {
		t.Fatalf("load identity: %v", err)
	}
	if !matchesFileIdentity(key, cert, ca, want) {
		t.Fatal("stored key, certificate or CA does not match the expected identity")
	}
	if _, err := loadIdentity(key, cert, ca); err != nil {
		t.Fatalf("stored key and certificate do not form a usable identity: %v", err)
	}
}

func writeLegacyFileIdentity(t *testing.T, dir string, id *Identity) {
	t.Helper()
	writeFile(t, dir, keyClientKey, string(id.KeyPEM))
	writeFile(t, dir, keyClientCert, string(id.CertPEM))
	writeFile(t, dir, keyCABundle, string(id.CABundle))
}

func matchesFileIdentity(key, cert, ca []byte, want *Identity) bool {
	return bytes.Equal(key, want.KeyPEM) && bytes.Equal(cert, want.CertPEM) && bytes.Equal(ca, want.CABundle)
}

func assertNoIdentityTemp(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read identity directory: %v", err)
	}
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".tmp") {
			t.Errorf("Save left %s behind", entry.Name())
		}
	}
}

// TestMemoryStoreLosesTheIdentityOnRestart pins the documented trade-off of
// the "no RBAC at all" posture: the identity survives the process and nothing
// more, which is why that mode needs a multi-use enrollment token.
func TestMemoryStoreLosesTheIdentityOnRestart(t *testing.T) {
	t.Parallel()

	store := &memoryIdentityStore{}
	if got := store.Describe(); got != "memory (not persisted)" {
		t.Errorf("Describe() = %q, want it to say nothing is persisted", got)
	}
	if _, _, _, err := store.Load(t.Context()); !errors.Is(err, ErrNoIdentity) {
		t.Fatalf("Load before enrollment = %v, want ErrNoIdentity", err)
	}
	if err := store.Save(t.Context(), []byte("key"), []byte("cert"), []byte("ca")); err != nil {
		t.Fatalf("Save: %v", err)
	}
	key, cert, ca, err := store.Load(t.Context())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if string(key) != "key" || string(cert) != "cert" || string(ca) != "ca" {
		t.Errorf("Load = (%s, %s, %s), want what was saved", key, cert, ca)
	}

	// The restart. A new process gets a new store, and the previous identity
	// is gone: this is the cost documented in docs/spoke-enrollment.md, not a
	// bug to be fixed by caching it somewhere.
	restarted := &memoryIdentityStore{}
	if _, _, _, err := restarted.Load(t.Context()); !errors.Is(err, ErrNoIdentity) {
		t.Errorf("a restarted memory store returned %v, want ErrNoIdentity: if this "+
			"ever persists, the documented reason for needing a multi-use token is gone", err)
	}
}

// TestGenerateKeyProducesAP256KeyThatNeverLeaves checks the shape the hub's CA
// will sign, and that the PEM is a PKCS#8 private key rather than anything
// else that happens to parse.
func TestGenerateKeyProducesAP256Key(t *testing.T) {
	t.Parallel()

	key, keyPEM, err := generateKey()
	if err != nil {
		t.Fatalf("generateKey: %v", err)
	}
	if key.Curve != elliptic.P256() {
		t.Errorf("curve = %v, want P-256: the hub's CA signs P-256", key.Curve)
	}
	if !strings.HasPrefix(string(keyPEM), "-----BEGIN PRIVATE KEY-----") {
		t.Errorf("key PEM starts %q, want a PKCS#8 block", string(keyPEM[:32]))
	}
	parsed, err := x509.ParsePKCS8PrivateKey(pemBlock(t, keyPEM))
	if err != nil {
		t.Fatalf("the encoded key does not parse back: %v", err)
	}
	if !parsed.(*ecdsa.PrivateKey).Equal(key) {
		t.Error("the encoded key is not the key that was generated")
	}

	other, _, err := generateKey()
	if err != nil {
		t.Fatalf("generateKey: %v", err)
	}
	if other.Equal(key) {
		t.Error("two calls produced the same key")
	}
}

// unusableCurve is an elliptic.Curve the standard library has no object
// identifier for, so a key on it cannot be marshalled. The embedded interface
// is nil and is never called: MarshalPKCS8PrivateKey rejects the curve before
// it asks it anything.
type unusableCurve struct{ elliptic.Curve }

// TestGenerateKeyFailures covers the two ways key generation can fail. Neither
// is reachable from a healthy process — that is the point of handling them:
// enrollment must report a CSPRNG or encoding failure, not proceed with a key
// it does not have.
func TestGenerateKeyFailures(t *testing.T) {
	original := spokeGenerateKey
	t.Cleanup(func() { spokeGenerateKey = original })

	boom := errors.New("the CSPRNG failed")
	t.Run("the CSPRNG fails", func(t *testing.T) {
		spokeGenerateKey = func(elliptic.Curve, io.Reader) (*ecdsa.PrivateKey, error) { return nil, boom }
		_, _, err := generateKey()
		if !errors.Is(err, boom) {
			t.Fatalf("generateKey = %v, want it to wrap the CSPRNG failure", err)
		}
		errContains(t, err, "generate key")
	})

	t.Run("the key cannot be encoded", func(t *testing.T) {
		spokeGenerateKey = func(elliptic.Curve, io.Reader) (*ecdsa.PrivateKey, error) {
			return &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: unusableCurve{}}}, nil
		}
		_, _, err := generateKey()
		errContains(t, err, "marshal key")
	})
}

// TestBuildCSRAsksForNothingThatMatters. The subject is decoration: the hub
// discards every requested subject and SAN and mints its own, which is what
// makes a CSR asking for CN=admin harmless. We still fill it in so the request
// is readable in a packet capture and in the hub's audit log.
func TestBuildCSRAsksForNothingThatMatters(t *testing.T) {
	t.Parallel()

	key, _, err := generateKey()
	if err != nil {
		t.Fatalf("generateKey: %v", err)
	}
	der, err := buildCSR(key, "prod-eu-1")
	if err != nil {
		t.Fatalf("buildCSR: %v", err)
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		t.Fatalf("the CSR does not parse: %v", err)
	}
	if err := csr.CheckSignature(); err != nil {
		t.Errorf("the CSR is not self-signed by the key: %v", err)
	}
	if csr.Subject.CommonName != "spoke:prod-eu-1" {
		t.Errorf("subject CN = %q, want spoke:prod-eu-1", csr.Subject.CommonName)
	}
	if len(csr.URIs) != 0 || len(csr.DNSNames) != 0 || len(csr.IPAddresses) != 0 {
		t.Errorf("the CSR requests SANs (%v, %v, %v); it must ask for nothing the "+
			"hub could be tempted to honour", csr.URIs, csr.DNSNames, csr.IPAddresses)
	}
	if !csr.PublicKey.(*ecdsa.PublicKey).Equal(key.Public()) {
		t.Error("the CSR does not carry the generated public key")
	}
}

// TestBuildCSRFailure covers the signing failure. It cannot happen with a key
// this package generated, which is exactly why the error is returned rather
// than ignored.
func TestBuildCSRFailure(t *testing.T) {
	original := spokeCreateCSR
	t.Cleanup(func() { spokeCreateCSR = original })

	boom := errors.New("the signer refused")
	spokeCreateCSR = func(io.Reader, *x509.CertificateRequest, any) ([]byte, error) { return nil, boom }

	key, _, err := generateKey()
	if err != nil {
		t.Fatalf("generateKey: %v", err)
	}
	if _, err := buildCSR(key, "prod-eu-1"); !errors.Is(err, boom) {
		t.Fatalf("buildCSR = %v, want it to wrap the signing failure", err)
	}
}

// TestLoadIdentity assembles what a store handed back, and refuses material
// that is not a matching key and certificate.
func TestLoadIdentity(t *testing.T) {
	t.Parallel()

	ca := newTestCA(t)
	key, keyPEM, err := generateKey()
	if err != nil {
		t.Fatalf("generateKey: %v", err)
	}
	certPEM := ca.issue(t, "prod-eu-1", key.Public())

	t.Run("a stored identity", func(t *testing.T) {
		t.Parallel()
		id, err := loadIdentity(keyPEM, certPEM, ca.pem)
		if err != nil {
			t.Fatalf("loadIdentity: %v", err)
		}
		if id.Leaf == nil {
			t.Fatal("the leaf certificate was not populated, so nothing can read the expiry")
		}
		if got := clusterIDFromCert(id.Leaf); got != "prod-eu-1" {
			t.Errorf("cluster from the leaf = %q, want prod-eu-1", got)
		}
		if string(id.KeyPEM) != string(keyPEM) || string(id.CertPEM) != string(certPEM) {
			t.Error("the encoded forms were not kept, so the identity cannot be written back unchanged")
		}
		if string(id.CABundle) != string(ca.pem) {
			t.Error("the trust bundle was not kept")
		}
	})

	t.Run("unusable material", func(t *testing.T) {
		t.Parallel()
		_, otherKeyPEM, err := generateKey()
		if err != nil {
			t.Fatalf("generateKey: %v", err)
		}
		for _, tc := range []struct {
			name             string
			keyPEM, certPEM  []byte
			wantErrSubstring string
		}{
			{name: "nothing at all", wantErrSubstring: "parse stored identity"},
			{name: "not PEM", keyPEM: []byte("garbage"), certPEM: []byte("garbage"),
				wantErrSubstring: "parse stored identity"},
			{name: "a key that does not match the certificate", keyPEM: otherKeyPEM, certPEM: certPEM,
				wantErrSubstring: "parse stored identity"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				id, err := loadIdentity(tc.keyPEM, tc.certPEM, nil)
				if id != nil {
					t.Error("a broken identity was still returned")
				}
				errContains(t, err, tc.wantErrSubstring)
			})
		}
	})
}

// pemBlock decodes the first PEM block's bytes.
func pemBlock(t *testing.T, data []byte) []byte {
	t.Helper()
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatalf("no PEM block in %q", data)
	}
	return block.Bytes
}
