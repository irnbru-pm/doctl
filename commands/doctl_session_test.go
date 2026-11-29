package commands

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/digitalocean/doctl/internal/oauth"
	"github.com/stretchr/testify/require"
)

type fixtureTransport func(*http.Request) (*http.Response, error)

func (f fixtureTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func stubOAuthTransport(t *testing.T, transport fixtureTransport) {
	t.Helper()
	previous := http.DefaultTransport
	http.DefaultTransport = transport
	t.Cleanup(func() { http.DefaultTransport = previous })
}

type fixtureBrokerRequest struct {
	Op, Profile     string
	Expected, Value *string
}

type fixtureBroker struct {
	mu       sync.Mutex
	records  map[string]*string
	requests []fixtureBrokerRequest
}

func newFixtureBroker(t *testing.T) *fixtureBroker {
	t.Helper()

	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	require.NoError(t, err)
	syscall.CloseOnExec(fds[0])
	syscall.CloseOnExec(fds[1])
	worker := os.NewFile(uintptr(fds[0]), "worker")
	peer := os.NewFile(uintptr(fds[1]), "fixture")
	prev, previousValue := broker, priorSession
	broker, priorSession = worker, nil
	fixture := &fixtureBroker{records: map[string]*string{}}
	done := make(chan struct{})
	t.Cleanup(func() {
		worker.Close()
		<-done
		broker, priorSession = prev, previousValue
	})
	go func() {
		defer close(done)
		defer peer.Close()
		for {
			var size uint32
			if binary.Read(peer, binary.BigEndian, &size) != nil || size == 0 || size > 262144 {
				return
			}
			buf := make([]byte, size)
			if _, err := io.ReadFull(peer, buf); err != nil {
				return
			}
			var request fixtureBrokerRequest
			if json.Unmarshal(buf, &request) != nil {
				return
			}
			reply := fixture.respond(request)
			if binary.Write(peer, binary.BigEndian, uint32(len(reply))) != nil {
				return
			}
			if _, err := peer.Write(reply); err != nil {
				return
			}
		}
	}()
	return fixture
}

func (f *fixtureBroker) respond(request fixtureBrokerRequest) []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, request)
	stored := f.records[request.Profile]
	if request.Op == "use" {
		encoded, _ := json.Marshal(stored)
		return []byte(`{"ok":true,"value":` + string(encoded) + `}`)
	}
	if !reflect.DeepEqual(stored, request.Expected) {
		return []byte(`{"ok":false,"error":"fixture credential changed"}`)
	}
	switch request.Op {
	case "save":
		f.records[request.Profile] = request.Value
	case "delete":
		delete(f.records, request.Profile)
	default:
		return []byte(`{"ok":false,"error":"unsupported fixture operation"}`)
	}
	return []byte(`{"ok":true,"value":null}`)
}

func (f *fixtureBroker) seed(t *testing.T, profile string, session managedSession) string {
	t.Helper()
	encoded, err := json.Marshal(session)
	require.NoError(t, err)
	value := string(encoded)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.records[profile] = &value
	return value
}

func (f *fixtureBroker) session(t *testing.T, profile string) *managedSession {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	stored := f.records[profile]
	if stored == nil {
		return nil
	}
	var session managedSession
	require.NoError(t, json.Unmarshal([]byte(*stored), &session))
	return &session
}

func (f *fixtureBroker) observedRequests() []fixtureBrokerRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]fixtureBrokerRequest(nil), f.requests...)
}

func TestIrnBruLoginAndRotate(t *testing.T) {
	cfg, _, fixture := newOAuthTestCmdConfig(t)
	Context = "work"
	stubOAuthLogin(t, func(_ context.Context, opts oauth.LoginOptions) (*oauth.Token, error) {
		require.Equal(t, oauth.DefaultClientID, opts.ClientID)
		return &oauth.Token{AccessToken: "fixture-access", RefreshToken: "fixture-refresh", Expiry: time.Now().Add(-time.Hour)}, nil
	})

	require.NoError(t, RunAuthLogin(cfg))
	requests := fixture.observedRequests()
	require.Len(t, requests, 2)
	read, save := requests[0], requests[1]
	require.Equal(t, "use", read.Op)
	require.Equal(t, "work", read.Profile)
	require.Equal(t, "save", save.Op)
	require.Nil(t, save.Expected)
	require.Contains(t, *save.Value, "fixture-refresh")
	data, err := cfgFileReader()
	require.NoError(t, err)
	require.NotContains(t, string(data), "fixture-access")
	require.NotContains(t, string(data), "fixture-refresh")

	stubOAuthTransport(t, func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != oauth.ServerMetadataFor(oauth.DefaultIssuer).TokenEndpoint || r.FormValue("refresh_token") != "fixture-refresh" {
			return nil, fmt.Errorf("unexpected fixture refresh request")
		}
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(`{"access_token":"fixture-new-access","refresh_token":"fixture-new-refresh","expires_in":3600}`))}, nil
	})
	require.NoError(t, refreshExpiredOAuthToken(cfg))
	requests = fixture.observedRequests()
	require.Len(t, requests, 3)
	rotation := requests[2]
	require.Equal(t, "work", rotation.Profile)
	require.Equal(t, "save", rotation.Op)
	require.Equal(t, save.Value, rotation.Expected)
	require.Contains(t, *rotation.Value, "fixture-new-access")
	require.Contains(t, *rotation.Value, "fixture-new-refresh")
}
