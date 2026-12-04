package glance

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

var dockerContainersWidgetTemplate = mustParseTemplate("docker-containers.html", "widget-base.html")

type dockerContainersWidget struct {
	widgetBase           `yaml:",inline"`
	HideByDefault        bool                         `yaml:"hide-by-default"`
	RunningOnly          bool                         `yaml:"running-only"`
	Category             string                       `yaml:"category"`
	SockPath             string                       `yaml:"sock-path"`
	EnableActions        bool                         `yaml:"enable-actions"`
	ReadOnly             bool                         `yaml:"read-only"`
	FormatContainerNames bool                         `yaml:"format-container-names"`
	Containers           dockerContainerList          `yaml:"-"`
	LabelOverrides       map[string]map[string]string `yaml:"containers"`

	// allowRemoteActions is only set in tests to exercise the action layer
	// against an in-process fake Docker API. Production initialization
	// rejects enable-actions on remote sources before requests can occur.
	allowRemoteActions bool `yaml:"-"`

	// actionCalls coalesces concurrent requests targeting the same
	// container and action so that the Docker API is only hit once.
	actionCalls sync.Map `yaml:"-"`
}

func (widget *dockerContainersWidget) initialize() error {
	widget.withTitle("Docker Containers").withCacheDuration(1 * time.Minute)

	if widget.SockPath == "" {
		widget.SockPath = "/var/run/docker.sock"
	}

	if widget.EnableActions && widget.ReadOnly {
		return fmt.Errorf("enable-actions cannot be used together with read-only")
	}

	if widget.EnableActions && isDockerRemoteSource(widget.SockPath) {
		return fmt.Errorf("enable-actions is only supported for local docker sockets, remote sources are read-only")
	}

	return nil
}

func (widget *dockerContainersWidget) update(ctx context.Context) {
	containers, err := fetchDockerContainers(
		widget.SockPath,
		widget.HideByDefault,
		widget.Category,
		widget.RunningOnly,
		widget.FormatContainerNames,
		widget.LabelOverrides,
		widget.controlsEnabled(),
	)
	if !widget.canContinueUpdateAfterHandlingErr(err) {
		return
	}

	containers.sortByStateIconThenName()
	widget.Containers = containers
}

func (widget *dockerContainersWidget) Render() template.HTML {
	return widget.renderTemplate(widget, dockerContainersWidgetTemplate)
}

// controlsEnabled reports whether the widget is allowed to render action
// buttons. Actions are opt-in and are never available on read-only
// deployments or remote Docker sources.
func (widget *dockerContainersWidget) controlsEnabled() bool {
	if !widget.EnableActions || widget.ReadOnly {
		return false
	}

	if !widget.allowRemoteActions && isDockerRemoteSource(widget.SockPath) {
		return false
	}

	return true
}

const (
	dockerContainerActionStart   = "start"
	dockerContainerActionStop    = "stop"
	dockerContainerActionRestart = "restart"
)

var validDockerContainerActions = map[string]bool{
	dockerContainerActionStart:   true,
	dockerContainerActionStop:    true,
	dockerContainerActionRestart: true,
}

// dockerContainerActionError carries an HTTP status code alongside the
// failure reason so the request handler can answer with the same semantics
// the Docker API used.
type dockerContainerActionError struct {
	statusCode int
	message    string
}

func (e *dockerContainerActionError) Error() string {
	return e.message
}

func newDockerContainerActionError(statusCode int, message string) *dockerContainerActionError {
	return &dockerContainerActionError{statusCode: statusCode, message: message}
}

type dockerContainerActionResponse struct {
	Success    bool   `json:"success"`
	State      string `json:"state"`
	StateText  string `json:"state_text"`
	StateIcon  string `json:"state_icon"`
	StatusCode int    `json:"-"`
}

// handleRequest processes POST /api/widgets/{id}/docker-containers/{action}
// requests. The body identifies the target by the container's Docker ID,
// never by its display name.
func (widget *dockerContainersWidget) handleRequest(w http.ResponseWriter, r *http.Request) {
	// The route only accepts POST, but keeping the check makes the handler
	// safe to reuse from other entry points.
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, `{"error": "method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}

	action := strings.TrimSuffix(r.PathValue("path"), "/")

	if !validDockerContainerActions[action] {
		http.Error(w, `{"error": "unknown container action"}`, http.StatusBadRequest)
		return
	}

	if !widget.controlsEnabled() {
		http.Error(w, `{"error": "container actions are not enabled for this widget"}`, http.StatusForbidden)
		return
	}

	var payload struct {
		ID string `json:"id"`
	}

	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&payload); err != nil {
		http.Error(w, `{"error": "invalid request body"}`, http.StatusBadRequest)
		return
	}

	response, err := widget.performContainerAction(r.Context(), action, payload.ID)
	if err != nil {
		statusCode := http.StatusInternalServerError
		var actionErr *dockerContainerActionError
		if errors.As(err, &actionErr) {
			statusCode = actionErr.statusCode
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(statusCode)
		json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(response.StatusCode)
	json.NewEncoder(w).Encode(response)
}

// performContainerAction re-checks permissions and resolves the real
// container ID against the live Docker API before performing the action.
// Concurrent calls for the same container/action pair are coalesced.
func (widget *dockerContainersWidget) performContainerAction(
	ctx context.Context,
	action string,
	targetID string,
) (*dockerContainerActionResponse, error) {
	if !widget.controlsEnabled() {
		return nil, newDockerContainerActionError(http.StatusForbidden, "container actions are not enabled for this widget")
	}

	targetID = strings.TrimSpace(targetID)
	if targetID == "" || !isDockerIdentifier(targetID) {
		return nil, newDockerContainerActionError(http.StatusBadRequest, "invalid container id")
	}

	callKey := targetID + "/" + action
	actionCall := widget.newActionCall(action, targetID)
	actual, loaded := widget.actionCalls.LoadOrStore(callKey, actionCall)
	call := actual.(*dockerActionCall)

	if loaded {
		return call.wait(ctx)
	}

	defer widget.actionCalls.Delete(callKey)

	return call.wait(ctx)
}

func (widget *dockerContainersWidget) newActionCall(action, targetID string) *dockerActionCall {
	return &dockerActionCall{
		done: make(chan struct{}),
		run: func() (*dockerContainerActionResponse, error) {
			return widget.executeContainerAction(action, targetID)
		},
	}
}

type dockerActionCall struct {
	once sync.Once
	done chan struct{}
	run  func() (*dockerContainerActionResponse, error)

	response *dockerContainerActionResponse
	err      error
}

func (call *dockerActionCall) wait(ctx context.Context) (*dockerContainerActionResponse, error) {
	call.once.Do(func() {
		call.response, call.err = call.run()
		close(call.done)
	})

	select {
	case <-call.done:
		return call.response, call.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// executeContainerAction performs the authoritative lookup of the container,
// verifies that it is both present on the Docker host and explicitly listed
// in the widget configuration, then issues the action request.
func (widget *dockerContainersWidget) executeContainerAction(action, targetID string) (*dockerContainerActionResponse, error) {
	containers, err := fetchDockerContainersFromSource(
		widget.SockPath,
		widget.Category,
		widget.RunningOnly,
		widget.LabelOverrides,
	)
	if err != nil {
		return nil, fmt.Errorf("resolving containers: %w", err)
	}

	target, err := resolveDockerContainerTarget(containers, targetID)
	if err != nil {
		return nil, err
	}

	if !widget.isContainerControllable(target) {
		return nil, newDockerContainerActionError(
			http.StatusForbidden,
			"container is not listed in the widget configuration",
		)
	}

	if err := sendDockerContainerAction(widget.SockPath, target.Id, action); err != nil {
		return nil, err
	}

	// Re-fetch from the Docker API so that the returned state reflects
	// what the daemon reports rather than what we assume happened.
	refreshed, err := fetchDockerContainersFromSource(
		widget.SockPath,
		widget.Category,
		widget.RunningOnly,
		widget.LabelOverrides,
	)
	if err != nil {
		return nil, fmt.Errorf("refreshing container state: %w", err)
	}

	for i := range refreshed {
		container := &refreshed[i]
		if container.Id != target.Id {
			continue
		}

		return &dockerContainerActionResponse{
			Success:    true,
			State:      strings.ToLower(container.State),
			StateText:  strings.ToLower(container.Status),
			StateIcon:  dockerContainerStateToStateIcon(container),
			StatusCode: http.StatusOK,
		}, nil
	}

	// The container disappeared after the action (e.g. it was removed),
	// report success but let the next full refresh reconcile the UI.
	return &dockerContainerActionResponse{
		Success:    true,
		State:      "",
		StateText:  "",
		StateIcon:  dockerContainerStateIconOther,
		StatusCode: http.StatusOK,
	}, nil
}

// isContainerControllable verifies that the resolved container is one the
// user explicitly listed in the widget's `containers` configuration. The
// Docker container name, not the display name override, is used for the
// comparison.
func (widget *dockerContainersWidget) isContainerControllable(container *dockerContainerJsonResponse) bool {
	if len(widget.LabelOverrides) == 0 {
		return false
	}

	name := strings.TrimLeft(itemAtIndexOrDefault(container.Names, 0, ""), "/")
	if name == "" {
		return false
	}

	_, listed := widget.LabelOverrides[name]
	return listed
}

// resolveDockerContainerTarget finds the unique container matching the
// provided ID. Matching on full ID, ID prefix or exact name is supported,
// but ambiguous or missing matches are rejected so that a display name can
// never be mistaken for an action target.
func resolveDockerContainerTarget(
	containers []dockerContainerJsonResponse,
	targetID string,
) (*dockerContainerJsonResponse, error) {
	var exactIDMatches []*dockerContainerJsonResponse
	var prefixIDMatches []*dockerContainerJsonResponse
	var exactNameMatches []*dockerContainerJsonResponse

	for i := range containers {
		container := &containers[i]
		name := strings.TrimLeft(itemAtIndexOrDefault(container.Names, 0, ""), "/")

		switch {
		case container.Id == targetID:
			exactIDMatches = append(exactIDMatches, container)
		case strings.HasPrefix(container.Id, targetID) && len(targetID) >= 12:
			prefixIDMatches = append(prefixIDMatches, container)
		case name == targetID:
			exactNameMatches = append(exactNameMatches, container)
		}
	}

	if len(exactIDMatches) == 1 {
		return exactIDMatches[0], nil
	}

	if len(exactIDMatches) > 1 {
		return nil, newDockerContainerActionError(
			http.StatusConflict,
			"multiple containers share the same id",
		)
	}

	if len(prefixIDMatches) == 1 {
		return prefixIDMatches[0], nil
	}

	if len(prefixIDMatches) > 1 {
		return nil, newDockerContainerActionError(
			http.StatusConflict,
			"container id prefix matches multiple containers",
		)
	}

	// Exact-name fallbacks only resolve when unambiguous, and the resolved
	// Docker ID is always used for the actual API request.
	if len(exactNameMatches) == 1 {
		return exactNameMatches[0], nil
	}

	if len(exactNameMatches) > 1 {
		return nil, newDockerContainerActionError(
			http.StatusConflict,
			"multiple containers share the same name",
		)
	}

	return nil, newDockerContainerActionError(http.StatusNotFound, "container not found")
}

// isDockerIdentifier rejects anything that is not a valid Docker object
// identifier (hex) or container name, keeping request payloads free of
// path traversal attempts.
func isDockerIdentifier(value string) bool {
	if value == "" || len(value) > 256 {
		return false
	}

	for _, char := range value {
		switch {
		case char >= 'a' && char <= 'z':
		case char >= 'A' && char <= 'Z':
		case char >= '0' && char <= '9':
		case char == '_' || char == '-' || char == '.':
		default:
			return false
		}
	}

	return true
}

func isDockerRemoteSource(source string) bool {
	return strings.HasPrefix(source, "tcp://") ||
		strings.HasPrefix(source, "http://") ||
		strings.HasPrefix(source, "https://")
}

const (
	dockerContainerLabelHide        = "glance.hide"
	dockerContainerLabelName        = "glance.name"
	dockerContainerLabelURL         = "glance.url"
	dockerContainerLabelDescription = "glance.description"
	dockerContainerLabelSameTab     = "glance.same-tab"
	dockerContainerLabelIcon        = "glance.icon"
	dockerContainerLabelID          = "glance.id"
	dockerContainerLabelParent      = "glance.parent"
	dockerContainerLabelCategory    = "glance.category"
)

const (
	dockerContainerStateIconOK     = "ok"
	dockerContainerStateIconPaused = "paused"
	dockerContainerStateIconWarn   = "warn"
	dockerContainerStateIconOther  = "other"
)

var dockerContainerStateIconPriorities = map[string]int{
	dockerContainerStateIconWarn:   0,
	dockerContainerStateIconOther:  1,
	dockerContainerStateIconPaused: 2,
	dockerContainerStateIconOK:     3,
}

type dockerContainerJsonResponse struct {
	Id     string                `json:"Id"`
	Names  []string              `json:"Names"`
	Image  string                `json:"Image"`
	State  string                `json:"State"`
	Status string                `json:"Status"`
	Labels dockerContainerLabels `json:"Labels"`
}

type dockerContainerLabels map[string]string

func (l *dockerContainerLabels) getOrDefault(label, def string) string {
	if l == nil {
		return def
	}

	v, ok := (*l)[label]
	if !ok {
		return def
	}

	if v == "" {
		return def
	}

	return v
}

type dockerContainer struct {
	Name         string
	ID           string
	URL          string
	SameTab      bool
	Image        string
	State        string
	StateText    string
	StateIcon    string
	Description  string
	Icon         customIconField
	Controllable bool
	Children     dockerContainerList
}

type dockerContainerList []dockerContainer

func (containers dockerContainerList) sortByStateIconThenName() {
	p := &dockerContainerStateIconPriorities

	sort.SliceStable(containers, func(a, b int) bool {
		if containers[a].StateIcon != containers[b].StateIcon {
			return (*p)[containers[a].StateIcon] < (*p)[containers[b].StateIcon]
		}

		return strings.ToLower(containers[a].Name) < strings.ToLower(containers[b].Name)
	})
}

func dockerContainerStateToStateIcon(container *dockerContainerJsonResponse) string {
	if strings.Contains(strings.ToLower(container.Status), "(unhealthy)") {
		return dockerContainerStateIconWarn
	}

	switch strings.ToLower(container.State) {
	case "running":
		return dockerContainerStateIconOK
	case "paused":
		return dockerContainerStateIconPaused
	case "exited", "dead":
		return dockerContainerStateIconWarn
	default:
		return dockerContainerStateIconOther
	}
}

func fetchDockerContainers(
	socketPath string,
	hideByDefault bool,
	category string,
	runningOnly bool,
	formatNames bool,
	labelOverrides map[string]map[string]string,
	controlsEnabled bool,
) (dockerContainerList, error) {
	containers, err := fetchDockerContainersFromSource(socketPath, category, runningOnly, labelOverrides)
	if err != nil {
		return nil, fmt.Errorf("fetching containers: %w", err)
	}

	containers, children := groupDockerContainerChildren(containers, hideByDefault)
	dockerContainers := make(dockerContainerList, 0, len(containers))

	for i := range containers {
		container := &containers[i]
		rawName := strings.TrimLeft(itemAtIndexOrDefault(container.Names, 0, ""), "/")

		// Controllability is keyed on the real Docker container name as
		// listed in the configuration, never on the (possibly overridden)
		// display name rendered in the UI.
		_, explicitlyConfigured := labelOverrides[rawName]

		dc := dockerContainer{
			Name:         deriveDockerContainerName(container, formatNames),
			ID:           container.Id,
			URL:          container.Labels.getOrDefault(dockerContainerLabelURL, ""),
			Description:  container.Labels.getOrDefault(dockerContainerLabelDescription, ""),
			SameTab:      stringToBool(container.Labels.getOrDefault(dockerContainerLabelSameTab, "false")),
			Image:        container.Image,
			State:        strings.ToLower(container.State),
			StateText:    strings.ToLower(container.Status),
			Icon:         newCustomIconField(container.Labels.getOrDefault(dockerContainerLabelIcon, "si:docker")),
			Controllable: controlsEnabled && explicitlyConfigured,
		}

		if idValue := container.Labels.getOrDefault(dockerContainerLabelID, ""); idValue != "" {
			if children, ok := children[idValue]; ok {
				for i := range children {
					child := &children[i]
					dc.Children = append(dc.Children, dockerContainer{
						Name:      deriveDockerContainerName(child, formatNames),
						StateText: child.Status,
						StateIcon: dockerContainerStateToStateIcon(child),
					})
				}
			}
		}

		dc.Children.sortByStateIconThenName()

		stateIconSupersededByChild := false
		for i := range dc.Children {
			if dc.Children[i].StateIcon == dockerContainerStateIconWarn {
				dc.StateIcon = dockerContainerStateIconWarn
				stateIconSupersededByChild = true
				break
			}
		}
		if !stateIconSupersededByChild {
			dc.StateIcon = dockerContainerStateToStateIcon(container)
		}

		dockerContainers = append(dockerContainers, dc)
	}

	return dockerContainers, nil
}

func deriveDockerContainerName(container *dockerContainerJsonResponse, formatNames bool) string {
	if v := container.Labels.getOrDefault(dockerContainerLabelName, ""); v != "" {
		return v
	}

	if len(container.Names) == 0 || container.Names[0] == "" {
		return "n/a"
	}

	name := strings.TrimLeft(container.Names[0], "/")

	if formatNames {
		name = strings.ReplaceAll(name, "_", " ")
		name = strings.ReplaceAll(name, "-", " ")

		words := strings.Split(name, " ")
		for i := range words {
			if len(words[i]) > 0 {
				words[i] = strings.ToUpper(words[i][:1]) + words[i][1:]
			}
		}
		name = strings.Join(words, " ")
	}

	return name
}

func groupDockerContainerChildren(
	containers []dockerContainerJsonResponse,
	hideByDefault bool,
) (
	[]dockerContainerJsonResponse,
	map[string][]dockerContainerJsonResponse,
) {
	parents := make([]dockerContainerJsonResponse, 0, len(containers))
	children := make(map[string][]dockerContainerJsonResponse)

	for i := range containers {
		container := &containers[i]

		if isDockerContainerHidden(container, hideByDefault) {
			continue
		}

		isParent := container.Labels.getOrDefault(dockerContainerLabelID, "") != ""
		parent := container.Labels.getOrDefault(dockerContainerLabelParent, "")

		if !isParent && parent != "" {
			children[parent] = append(children[parent], *container)
		} else {
			parents = append(parents, *container)
		}
	}

	return parents, children
}

func isDockerContainerHidden(container *dockerContainerJsonResponse, hideByDefault bool) bool {
	if v := container.Labels.getOrDefault(dockerContainerLabelHide, ""); v != "" {
		return stringToBool(v)
	}

	return hideByDefault
}

// newDockerHTTPClient builds the HTTP client and base URL for either a
// local Unix socket or a remote TCP/HTTP Docker daemon.
func newDockerHTTPClient(source string) (string, *http.Client, error) {
	if isDockerRemoteSource(source) {
		baseURL, err := dockerContainersRemoteSourceURL(source)
		if err != nil {
			return "", nil, err
		}

		return baseURL, &http.Client{Timeout: 10 * time.Second}, nil
	}

	return "http://docker", &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
				return net.Dial("unix", source)
			},
		},
	}, nil
}

func fetchDockerContainersFromSource(
	source string,
	category string,
	runningOnly bool,
	labelOverrides map[string]map[string]string,
) ([]dockerContainerJsonResponse, error) {
	requestBaseURL, client, err := newDockerHTTPClient(source)
	if err != nil {
		return nil, err
	}

	fetchAll := ternary(runningOnly, "false", "true")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	request, err := http.NewRequestWithContext(ctx, "GET", requestBaseURL+"/containers/json?all="+fetchAll, nil)
	if err != nil {
		return nil, fmt.Errorf("creating request: %w", err)
	}

	response, err := client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("sending request to socket: %w", err)
	}
	defer response.Body.Close()

	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("non-200 response status: %s", response.Status)
	}

	var containers []dockerContainerJsonResponse
	if err := json.NewDecoder(response.Body).Decode(&containers); err != nil {
		return nil, fmt.Errorf("decoding response: %w", err)
	}

	for i := range containers {
		container := &containers[i]
		name := strings.TrimLeft(itemAtIndexOrDefault(container.Names, 0, ""), "/")

		if name == "" {
			continue
		}

		overrides, ok := labelOverrides[name]
		if !ok {
			continue
		}

		if container.Labels == nil {
			container.Labels = make(dockerContainerLabels)
		}

		for label, value := range overrides {
			container.Labels["glance."+label] = value
		}
	}

	// We have to filter here instead of using the `filters` parameter of Docker's API
	// because the user may define a category override within their config
	if category != "" {
		filtered := make([]dockerContainerJsonResponse, 0, len(containers))

		for i := range containers {
			container := &containers[i]

			if container.Labels.getOrDefault(dockerContainerLabelCategory, "") == category {
				filtered = append(filtered, *container)
			}
		}

		containers = filtered
	}

	return containers, nil
}

// sendDockerContainerAction issues a start/stop/restart request against the
// Docker daemon. The container ID has already been resolved and authorized
// by the caller, so this function only deals with transport semantics.
func sendDockerContainerAction(socketPath, containerID, action string) error {
	requestBaseURL, client, err := newDockerHTTPClient(socketPath)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	request, err := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		fmt.Sprintf("%s/containers/%s/%s", requestBaseURL, url.PathEscape(containerID), action),
		bytes.NewReader(nil),
	)
	if err != nil {
		return fmt.Errorf("creating action request: %w", err)
	}

	response, err := client.Do(request)
	if err != nil {
		return fmt.Errorf("sending action request: %w", err)
	}
	defer response.Body.Close()

	switch response.StatusCode {
	case http.StatusNoContent, http.StatusOK:
		return nil
	case http.StatusNotFound:
		body, _ := io.ReadAll(io.LimitReader(response.Body, 512))
		return newDockerContainerActionError(http.StatusNotFound, fmt.Sprintf("container not found: %s", strings.TrimSpace(string(body))))
	case http.StatusForbidden, http.StatusUnauthorized:
		body, _ := io.ReadAll(io.LimitReader(response.Body, 512))
		message := strings.TrimSpace(string(body))
		if message == "" {
			message = "docker daemon refused the action"
		}

		return newDockerContainerActionError(response.StatusCode, message)
	case http.StatusConflict:
		body, _ := io.ReadAll(io.LimitReader(response.Body, 512))
		message := strings.TrimSpace(string(body))
		if message == "" {
			message = "container is not in a state that allows this action"
		}

		return newDockerContainerActionError(http.StatusConflict, message)
	default:
		body, _ := io.ReadAll(io.LimitReader(response.Body, 512))
		message := strings.TrimSpace(string(body))
		if message == "" {
			message = fmt.Sprintf("unexpected docker API status: %s", response.Status)
		}

		return newDockerContainerActionError(http.StatusBadGateway, message)
	}
}

func dockerContainersRemoteSourceURL(source string) (string, error) {
	parsed, err := url.Parse(source)
	if err != nil {
		return "", fmt.Errorf("parsing URL: %w", err)
	}

	scheme := parsed.Scheme
	if scheme == "tcp" {
		scheme = "http"
	}

	port := parsed.Port()
	if port == "" {
		if scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}

	return scheme + "://" + net.JoinHostPort(parsed.Hostname(), port), nil
}
