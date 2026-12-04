package glance

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

// fakeDockerAPI is an in-process stand-in for the Docker Engine API. It
// records every request it receives so tests can assert on the exact number
// and target of API calls.
type fakeDockerAPI struct {
	server *httptest.Server

	mu           sync.Mutex
	containers   []dockerContainerJsonResponse
	actionStatus map[string]int // key: "id action" -> status code
	requestCount atomic.Int64
	actionCalls  atomic.Int64
	listCalls    atomic.Int64

	blockMu       sync.Mutex
	blockArmed    bool
	blockConsumed bool
	actionStarted chan struct{}
	blockAction   chan struct{}
}

func newFakeDockerAPI(t *testing.T, containers []dockerContainerJsonResponse) *fakeDockerAPI {
	t.Helper()

	api := &fakeDockerAPI{
		containers:   containers,
		actionStatus: make(map[string]int),
	}

	mux := http.NewServeMux()

	mux.HandleFunc("GET /containers/json", func(w http.ResponseWriter, r *http.Request) {
		api.listCalls.Add(1)
		api.requestCount.Add(1)

		api.mu.Lock()
		defer api.mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(api.containers)
	})

	mux.HandleFunc("POST /containers/{id}/{action}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		action := r.PathValue("action")

		api.actionCalls.Add(1)
		api.requestCount.Add(1)

		// When a test arms blocking, hold the first action call and signal
		// that it has started so the test can release it after spawning
		// concurrent requests. Only the first call blocks; any additional
		// calls that slip through proceed immediately.
		api.blockMu.Lock()
		shouldBlock := api.blockArmed && !api.blockConsumed
		if shouldBlock {
			api.blockConsumed = true
			started := api.actionStarted
			block := api.blockAction
			api.blockMu.Unlock()
			close(started)
			<-block
		} else {
			api.blockMu.Unlock()
		}

		api.mu.Lock()
		status, configured := api.actionStatus[id+" "+action]
		if !configured {
			status = http.StatusNoContent
		}

		// Mutate the container state to mimic the real daemon.
		if status == http.StatusNoContent || status == http.StatusOK {
			for i := range api.containers {
				if api.containers[i].Id == id {
					switch action {
					case "start", "restart":
						api.containers[i].State = "running"
						api.containers[i].Status = "Up 1 second"
					case "stop":
						api.containers[i].State = "exited"
						api.containers[i].Status = "Exited (0)"
					}
				}
			}
		}
		api.mu.Unlock()

		if status == http.StatusNoContent {
			w.WriteHeader(http.StatusNoContent)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		fmt.Fprintf(w, `{"message": "fake docker API status %d"}`, status)
	})

	api.server = httptest.NewServer(mux)
	t.Cleanup(api.server.Close)

	return api
}

func (api *fakeDockerAPI) source() string {
	return "tcp://" + strings.TrimPrefix(api.server.URL, "http://")
}

func (api *fakeDockerAPI) setActionStatus(id, action string, status int) {
	api.mu.Lock()
	defer api.mu.Unlock()
	api.actionStatus[id+" "+action] = status
}

// armBlocking makes the next Docker action API call block until
// releaseBlocking is called, and returns a channel that is closed once the
// call has reached the fake daemon.
func (api *fakeDockerAPI) armBlocking() <-chan struct{} {
	api.blockMu.Lock()
	defer api.blockMu.Unlock()

	api.blockArmed = true
	api.blockConsumed = false
	api.actionStarted = make(chan struct{})
	api.blockAction = make(chan struct{})

	return api.actionStarted
}

func (api *fakeDockerAPI) releaseBlocking() {
	api.blockMu.Lock()
	block := api.blockAction
	api.blockArmed = false
	api.blockMu.Unlock()

	close(block)
}

func (api *fakeDockerAPI) snapshot() []dockerContainerJsonResponse {
	api.mu.Lock()
	defer api.mu.Unlock()

	out := make([]dockerContainerJsonResponse, len(api.containers))
	copy(out, api.containers)
	return out
}

func newTestDockerWidget(t *testing.T, source string, controllableNames ...string) *dockerContainersWidget {
	t.Helper()

	overrides := make(map[string]map[string]string, len(controllableNames))
	for _, name := range controllableNames {
		overrides[name] = map[string]string{"name": name + "-display"}
	}

	remote := isDockerRemoteSource(source)

	widget := &dockerContainersWidget{
		SockPath:       source,
		EnableActions:  !remote,
		LabelOverrides: overrides,
	}

	if err := widget.initialize(); err != nil {
		t.Fatalf("initialize() returned an error: %v", err)
	}

	// Tests exercising the action layer against the in-process fake remote
	// API enable controls explicitly. Production initialization rejects
	// this combination, so the transport gate is bypassed only here.
	if remote {
		widget.EnableActions = true
		widget.allowRemoteActions = true
	}

	return widget
}

func TestDockerContainersControlsDisabledByDefault(t *testing.T) {
	api := newFakeDockerAPI(t, []dockerContainerJsonResponse{
		{Id: "abc123", Names: []string{"/web"}, State: "running", Status: "Up 2 hours"},
	})

	widget := &dockerContainersWidget{SockPath: api.source()}
	if err := widget.initialize(); err != nil {
		t.Fatalf("initialize() returned an error: %v", err)
	}

	if widget.controlsEnabled() {
		t.Fatal("controls should be disabled when enable-actions is not set")
	}

	widget.update(context.Background())

	for _, container := range widget.Containers {
		if container.Controllable {
			t.Fatalf("container %q should not be controllable by default", container.Name)
		}
	}
}

func TestDockerContainersActionsRemoteSourceRejected(t *testing.T) {
	api := newFakeDockerAPI(t, nil)

	widget := &dockerContainersWidget{
		SockPath:      api.source(),
		EnableActions: true,
	}

	err := widget.initialize()
	if err == nil {
		t.Fatal("expected an error when enabling actions for a remote source")
	}

	if !strings.Contains(err.Error(), "read-only") {
		t.Fatalf("expected read-only error, got: %v", err)
	}
}

func TestDockerContainersReadOnlyRejectsActions(t *testing.T) {
	widget := &dockerContainersWidget{
		SockPath:      "/var/run/docker.sock",
		EnableActions: true,
		ReadOnly:      true,
	}

	err := widget.initialize()
	if err == nil {
		t.Fatal("expected an error when enabling actions in read-only mode")
	}
}

func TestDockerContainersOnlyListedContainersControllable(t *testing.T) {
	api := newFakeDockerAPI(t, []dockerContainerJsonResponse{
		{
			Id:     "id-listed",
			Names:  []string{"/listed"},
			State:  "running",
			Status: "Up",
			Labels: dockerContainerLabels{dockerContainerLabelName: "Pretty Listed Name"},
		},
		{Id: "id-unlisted", Names: []string{"/unlisted"}, State: "exited", Status: "Exited"},
	})

	widget := newTestDockerWidget(t, api.source(), "listed")
	widget.update(context.Background())

	byName := make(map[string]dockerContainer)
	for _, container := range widget.Containers {
		byName[container.Name] = container
	}

	// newTestDockerWidget applies a "listed-display" name override, proving
	// controllability is derived from the real docker name rather than the
	// rendered display name.
	listed, ok := byName["listed-display"]
	if !ok {
		t.Fatalf("expected display-name override to be rendered, got: %v", byName)
	}

	if !listed.Controllable {
		t.Fatal("explicitly listed container should be controllable even with a display-name override")
	}

	if byName["unlisted"].Controllable {
		t.Fatal("container absent from config should not be controllable")
	}
}

func TestDockerContainerResolveTargetDisplayNameNotUsed(t *testing.T) {
	containers := []dockerContainerJsonResponse{
		{
			Id:    "aaaa1111bbbb2222cccc3333dddd4444",
			Names: []string{"/db"},
			Labels: dockerContainerLabels{
				dockerContainerLabelName: "My Fancy Database",
			},
		},
	}

	t.Run("resolves by id", func(t *testing.T) {
		target, err := resolveDockerContainerTarget(containers, "aaaa1111bbbb2222cccc3333dddd4444")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if target.Id != containers[0].Id {
			t.Fatalf("resolved wrong container: %s", target.Id)
		}
	})

	t.Run("resolves by id prefix", func(t *testing.T) {
		target, err := resolveDockerContainerTarget(containers, "aaaa1111bbbb")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if target.Id != containers[0].Id {
			t.Fatalf("resolved wrong container: %s", target.Id)
		}
	})

	t.Run("rejects display name", func(t *testing.T) {
		_, err := resolveDockerContainerTarget(containers, "My Fancy Database")
		if err == nil {
			t.Fatal("expected display name to be rejected")
		}

		var actionErr *dockerContainerActionError
		if !errors.As(err, &actionErr) || actionErr.statusCode != http.StatusNotFound {
			t.Fatalf("expected 404 action error, got: %v", err)
		}
	})

	t.Run("rejects unknown id", func(t *testing.T) {
		_, err := resolveDockerContainerTarget(containers, "000000000000")
		if err == nil {
			t.Fatal("expected unknown id to be rejected")
		}
	})
}

func TestDockerContainerResolveDuplicateNames(t *testing.T) {
	// Two containers share the same name (possible when one is stopped and
	// a new one took over the name). The display name must never pick one
	// arbitrarily.
	containers := []dockerContainerJsonResponse{
		{Id: "1111111111111111111111111111111111111111111111111111111111111111", Names: []string{"/web"}},
		{Id: "2222222222222222222222222222222222222222222222222222222222222222", Names: []string{"/web"}},
	}

	t.Run("exact ids still resolve", func(t *testing.T) {
		target, err := resolveDockerContainerTarget(containers, containers[1].Id)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if target.Id != containers[1].Id {
			t.Fatalf("expected second container, got %s", target.Id)
		}
	})

	t.Run("ambiguous name is rejected", func(t *testing.T) {
		_, err := resolveDockerContainerTarget(containers, "web")
		if err == nil {
			t.Fatal("expected duplicate name resolution to fail")
		}

		var actionErr *dockerContainerActionError
		if !errors.As(err, &actionErr) || actionErr.statusCode != http.StatusConflict {
			t.Fatalf("expected 409 conflict, got: %v", err)
		}
	})
}

func TestDockerContainerActionPermissionDenied(t *testing.T) {
	api := newFakeDockerAPI(t, []dockerContainerJsonResponse{
		{Id: "denied-id", Names: []string{"/denied"}, State: "running", Status: "Up"},
	})
	api.setActionStatus("denied-id", "stop", http.StatusForbidden)

	// The action sender and error mapping are exercised directly against
	// the fake API, independent of widget-level gating.
	err := sendDockerContainerAction(api.source(), "denied-id", "stop")
	if err == nil {
		t.Fatal("expected a permission error")
	}

	var actionErr *dockerContainerActionError
	if !errors.As(err, &actionErr) {
		t.Fatalf("expected dockerContainerActionError, got %T: %v", err, err)
	}

	if actionErr.statusCode != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", actionErr.statusCode)
	}
}

func TestDockerContainerActionUnlistedContainerForbidden(t *testing.T) {
	api := newFakeDockerAPI(t, []dockerContainerJsonResponse{
		{Id: "listed-id", Names: []string{"/listed"}, State: "running", Status: "Up"},
		{Id: "rogue-id", Names: []string{"/rogue"}, State: "running", Status: "Up"},
	})

	widget := newTestDockerWidget(t, api.source(), "listed")

	// newTestDockerWidget re-enables controls for fake remote sources so
	// the server-side authorization layer can be exercised directly.
	_, err := widget.executeContainerAction("stop", "rogue-id")
	if err == nil {
		t.Fatal("expected unlisted container action to be forbidden")
	}

	var actionErr *dockerContainerActionError
	if !errors.As(err, &actionErr) || actionErr.statusCode != http.StatusForbidden {
		t.Fatalf("expected 403 forbidden, got: %v", err)
	}

	if api.actionCalls.Load() != 0 {
		t.Fatalf("no Docker action API call should have been made, got %d", api.actionCalls.Load())
	}
}

func TestDockerContainerActionUsesIDNotDisplayName(t *testing.T) {
	api := newFakeDockerAPI(t, []dockerContainerJsonResponse{
		{
			Id:     "real-container-id",
			Names:  []string{"/actual-name"},
			State:  "exited",
			Status: "Exited (0)",
			Labels: dockerContainerLabels{dockerContainerLabelName: "Pretty Display Name"},
		},
	})

	widget := newTestDockerWidget(t, api.source(), "actual-name")

	response, err := widget.executeContainerAction("start", "real-container-id")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if !response.Success {
		t.Fatal("expected successful response")
	}

	if response.State != "running" {
		t.Fatalf("expected refreshed state running, got %q", response.State)
	}

	// The API must have been called with the ID, never the display name.
	foundIDTarget := false
	for _, container := range api.snapshot() {
		if container.Id == "real-container-id" && container.State == "running" {
			foundIDTarget = true
		}
	}

	if !foundIDTarget {
		t.Fatal("Docker API was not called with the resolved container ID")
	}
}

func TestDockerContainerActionConcurrentRestartCoalesced(t *testing.T) {
	api := newFakeDockerAPI(t, []dockerContainerJsonResponse{
		{Id: "concurrent-id", Names: []string{"/concurrent"}, State: "running", Status: "Up 3 hours"},
	})

	widget := newTestDockerWidget(t, api.source(), "concurrent")

	const goroutines = 8
	var wg sync.WaitGroup
	responses := make([]*dockerContainerActionResponse, goroutines)
	errs := make([]error, goroutines)

	// Arm the block before any goroutine starts so the first action API
	// call is guaranteed to wait inside the fake daemon.
	started := api.armBlocking()

	wg.Add(goroutines)
	for i := 0; i < goroutines; i++ {
		go func(index int) {
			defer wg.Done()
			responses[index], errs[index] = widget.performContainerAction(
				context.Background(),
				"restart",
				"concurrent-id",
			)
		}(i)
	}

	// Wait until the first request reaches the fake daemon. The other
	// goroutines join the singleflight call while it is in progress.
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for the Docker action call to start")
	}

	api.releaseBlocking()

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for coalesced action calls to finish")
	}

	for i, err := range errs {
		if err != nil {
			t.Fatalf("goroutine %d returned an error: %v", i, err)
		}

		if responses[i] == nil || !responses[i].Success {
			t.Fatalf("goroutine %d did not receive a successful response", i)
		}
	}

	if got := api.actionCalls.Load(); got != 1 {
		t.Fatalf("expected exactly 1 Docker restart API call, got %d", got)
	}

	// Each coalesced call still re-fetches state through the shared result,
	// but the list endpoint must at minimum have been called for the
	// resolution and refresh of the single underlying action.
	if got := api.listCalls.Load(); got < 2 {
		t.Fatalf("expected at least 2 list calls (resolve + refresh), got %d", got)
	}
}

func TestDockerContainerActionRefreshedStateMatchesDaemon(t *testing.T) {
	api := newFakeDockerAPI(t, []dockerContainerJsonResponse{
		{Id: "state-id", Names: []string{"/stateful"}, State: "running", Status: "Up 5 minutes"},
	})

	widget := newTestDockerWidget(t, api.source(), "stateful")

	response, err := widget.executeContainerAction("stop", "state-id")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if response.State != "exited" {
		t.Fatalf("expected state exited after stop, got %q", response.State)
	}

	if response.StateIcon != dockerContainerStateIconWarn {
		t.Fatalf("expected warn icon for exited container, got %q", response.StateIcon)
	}

	latest := api.snapshot()[0]
	if latest.State != "exited" {
		t.Fatalf("daemon state not updated: %+v", latest)
	}
}

func TestDockerContainerActionHTTPHandler(t *testing.T) {
	api := newFakeDockerAPI(t, []dockerContainerJsonResponse{
		{Id: "http-id", Names: []string{"/httpdemo"}, State: "exited", Status: "Exited"},
	})

	widget := newTestDockerWidget(t, api.source(), "httpdemo")
	widget.EnableActions = true

	t.Run("rejects non-POST", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/widgets/1/start", nil)
		rec := httptest.NewRecorder()

		widget.handleRequest(rec, req)

		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("expected 405, got %d", rec.Code)
		}
	})

	t.Run("rejects unknown action", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/widgets/1/explode", strings.NewReader(`{"id":"http-id"}`))
		rec := httptest.NewRecorder()

		widget.handleRequest(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400, got %d", rec.Code)
		}
	})

	t.Run("rejects invalid body", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/widgets/1/start", strings.NewReader("not-json"))
		rec := httptest.NewRecorder()

		widget.handleRequest(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400, got %d", rec.Code)
		}
	})

	t.Run("starts container and returns refreshed state", func(t *testing.T) {
		body := `{"id":"http-id"}`
		req := httptest.NewRequest(http.MethodPost, "/api/widgets/1/start", strings.NewReader(body))
		req.SetPathValue("path", "start")
		rec := httptest.NewRecorder()

		widget.handleRequest(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
		}

		var response dockerContainerActionResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
			t.Fatalf("decoding response: %v", err)
		}

		if !response.Success || response.State != "running" {
			t.Fatalf("unexpected response: %+v", response)
		}
	})

	t.Run("daemon 403 maps to 403", func(t *testing.T) {
		api.setActionStatus("http-id", "stop", http.StatusForbidden)

		body := `{"id":"http-id"}`
		req := httptest.NewRequest(http.MethodPost, "/api/widgets/1/stop", strings.NewReader(body))
		req.SetPathValue("path", "stop")
		rec := httptest.NewRecorder()

		widget.handleRequest(rec, req)

		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403, got %d: %s", rec.Code, rec.Body.String())
		}
	})
}

func TestDockerContainerActionDisabledControlsHandler(t *testing.T) {
	api := newFakeDockerAPI(t, []dockerContainerJsonResponse{
		{Id: "off-id", Names: []string{"/off"}, State: "running", Status: "Up"},
	})

	widget := newTestDockerWidget(t, api.source(), "off")
	widget.EnableActions = false

	req := httptest.NewRequest(http.MethodPost, "/api/widgets/1/stop", strings.NewReader(`{"id":"off-id"}`))
	req.SetPathValue("path", "stop")
	rec := httptest.NewRecorder()

	widget.handleRequest(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when controls are disabled, got %d", rec.Code)
	}

	if api.actionCalls.Load() != 0 {
		t.Fatalf("no Docker API action call expected, got %d", api.actionCalls.Load())
	}
}

func TestDockerContainerActionMalformedIdentifierRejected(t *testing.T) {
	widget := newTestDockerWidget(t, "/var/run/docker.sock", "listed")

	for _, bad := range []string{
		"",
		"../../etc/passwd",
		"id with spaces",
		strings.Repeat("a", 300),
	} {
		_, err := widget.performContainerAction(context.Background(), "start", bad)
		if err == nil {
			t.Fatalf("expected identifier %q to be rejected", bad)
		}

		var actionErr *dockerContainerActionError
		if !errors.As(err, &actionErr) || actionErr.statusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 for %q, got: %v", bad, err)
		}
	}
}

func TestDockerContainersUpdateIncludesIDs(t *testing.T) {
	api := newFakeDockerAPI(t, []dockerContainerJsonResponse{
		{Id: "id-one", Names: []string{"/one"}, State: "running", Status: "Up"},
		{Id: "id-two", Names: []string{"/two"}, State: "exited", Status: "Exited"},
	})

	widget := newTestDockerWidget(t, api.source(), "one", "two")
	widget.update(context.Background())

	ids := make(map[string]bool)
	for _, container := range widget.Containers {
		ids[container.ID] = true
	}

	if !ids["id-one"] || !ids["id-two"] {
		t.Fatalf("expected both container IDs in rendered data, got %v", ids)
	}
}

func newDockerActionTestApplication(t *testing.T, dockerWidget *dockerContainersWidget) *application {
	t.Helper()

	app := &application{
		widgetByID: map[uint64]widget{
			dockerWidget.GetID(): dockerWidget,
		},
	}

	return app
}

func TestWidgetRequestRequiresAuthentication(t *testing.T) {
	api := newFakeDockerAPI(t, []dockerContainerJsonResponse{
		{Id: "auth-id", Names: []string{"/auth"}, State: "running", Status: "Up"},
	})
	widget := newTestDockerWidget(t, api.source(), "auth")

	app := newDockerActionTestApplication(t, widget)
	app.RequiresAuth = true

	req := httptest.NewRequest(http.MethodPost, "/api/widgets/1/stop", strings.NewReader(`{"id":"auth-id"}`))
	rec := httptest.NewRecorder()

	app.handleWidgetRequest(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without a session, got %d", rec.Code)
	}

	if api.actionCalls.Load() != 0 {
		t.Fatalf("no Docker API call expected when unauthorized, got %d", api.actionCalls.Load())
	}
}

func TestWidgetRequestRejectsCrossOrigin(t *testing.T) {
	api := newFakeDockerAPI(t, []dockerContainerJsonResponse{
		{Id: "origin-id", Names: []string{"/origin"}, State: "running", Status: "Up"},
	})
	widget := newTestDockerWidget(t, api.source(), "origin")
	app := newDockerActionTestApplication(t, widget)

	req := httptest.NewRequest(http.MethodPost, "/api/widgets/1/stop", strings.NewReader(`{"id":"origin-id"}`))
	req.Host = "glance.example.com"
	req.Header.Set("Origin", "https://evil.example.com")
	rec := httptest.NewRecorder()

	app.handleWidgetRequest(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin request, got %d", rec.Code)
	}

	if api.actionCalls.Load() != 0 {
		t.Fatalf("no Docker API call expected for cross-origin request, got %d", api.actionCalls.Load())
	}
}

func TestWidgetRequestAcceptsSameOrigin(t *testing.T) {
	api := newFakeDockerAPI(t, []dockerContainerJsonResponse{
		{Id: "same-id", Names: []string{"/same"}, State: "running", Status: "Up"},
	})
	widget := newTestDockerWidget(t, api.source(), "same")
	app := newDockerActionTestApplication(t, widget)

	req := httptest.NewRequest(http.MethodPost, "/api/widgets/1/stop", strings.NewReader(`{"id":"same-id"}`))
	req.Host = "glance.example.com"
	req.Header.Set("Origin", "https://glance.example.com")
	req.SetPathValue("widget", fmt.Sprintf("%d", widget.GetID()))
	req.SetPathValue("path", "stop")
	rec := httptest.NewRecorder()

	app.handleWidgetRequest(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for same-origin request, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestWidgetRequestUnknownWidgetReturnsNotFound(t *testing.T) {
	api := newFakeDockerAPI(t, nil)
	widget := newTestDockerWidget(t, api.source())
	app := newDockerActionTestApplication(t, widget)

	req := httptest.NewRequest(http.MethodPost, "/api/widgets/9999/stop", strings.NewReader(`{"id":"x"}`))
	req.SetPathValue("widget", "9999")
	rec := httptest.NewRecorder()

	app.handleWidgetRequest(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown widget, got %d", rec.Code)
	}
}

func TestDockerContainersTemplateRendersActionsOnlyForControllable(t *testing.T) {
	widget := &dockerContainersWidget{}
	if err := widget.initialize(); err != nil {
		t.Fatalf("initialize() returned an error: %v", err)
	}
	widget.ContentAvailable = true

	widget.Containers = dockerContainerList{
		{
			Name:         "Controlled",
			ID:           "controlled-id",
			State:        "exited",
			StateText:    "exited",
			StateIcon:    dockerContainerStateIconWarn,
			Icon:         newCustomIconField("si:docker"),
			Controllable: true,
		},
		{
			Name:      "Read Only",
			ID:        "readonly-id",
			State:     "running",
			StateText: "up",
			StateIcon: dockerContainerStateIconOK,
			Icon:      newCustomIconField("si:docker"),
		},
	}

	rendered := string(widget.Render())

	if !strings.Contains(rendered, `data-docker-container-id="controlled-id"`) {
		t.Fatal("expected controllable container row to carry its docker id")
	}

	if strings.Contains(rendered, `data-docker-container-id="readonly-id"`) {
		t.Fatal("uncontrollable container must not expose a container id data attribute")
	}

	for _, action := range []string{"start", "stop", "restart"} {
		marker := `data-docker-action="` + action + `"`
		if !strings.Contains(rendered, marker) {
			t.Fatalf("expected rendered template to contain %s button", action)
		}
	}

	if count := strings.Count(rendered, "data-docker-actions"); count != 1 {
		t.Fatalf("expected exactly one action group, got %d", count)
	}
}

func TestDockerContainersTemplateNoActionsByDefault(t *testing.T) {
	widget := &dockerContainersWidget{}
	if err := widget.initialize(); err != nil {
		t.Fatalf("initialize() returned an error: %v", err)
	}
	widget.ContentAvailable = true

	widget.Containers = dockerContainerList{
		{
			Name:      "Plain",
			ID:        "plain-id",
			State:     "running",
			StateText: "up",
			StateIcon: dockerContainerStateIconOK,
			Icon:      newCustomIconField("si:docker"),
		},
	}

	rendered := string(widget.Render())

	if strings.Contains(rendered, "data-docker-action") {
		t.Fatal("no action buttons should render when controls are disabled")
	}
}

func TestDockerContainersWidgetYAMLInitialization(t *testing.T) {
	tests := []struct {
		name    string
		yaml    string
		wantErr bool
	}{
		{
			name: "actions disabled by default",
			yaml: `type: docker-containers`,
		},
		{
			name: "actions enabled on local socket",
			yaml: "type: docker-containers\nenable-actions: true",
		},
		{
			name:    "actions enabled on remote socket rejected",
			yaml:    "type: docker-containers\nsock-path: tcp://10.0.0.1:2375\nenable-actions: true",
			wantErr: true,
		},
		{
			name:    "read-only together with actions rejected",
			yaml:    "type: docker-containers\nenable-actions: true\nread-only: true",
			wantErr: true,
		},
		{
			name: "remote socket without actions stays read-only",
			yaml: "type: docker-containers\nsock-path: tcp://10.0.0.1:2375",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var widget dockerContainersWidget
			if err := yaml.Unmarshal([]byte(tt.yaml), &widget); err != nil {
				t.Fatalf("unmarshal error: %v", err)
			}

			err := widget.initialize()

			if tt.wantErr && err == nil {
				t.Fatal("expected an initialization error, got nil")
			}

			if !tt.wantErr && err != nil {
				t.Fatalf("unexpected initialization error: %v", err)
			}
		})
	}
}
