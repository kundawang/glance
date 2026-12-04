package glance

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const (
	kubernetesNamespaceList = "/apis/networking.k8s.io/v1/namespaces/%s/ingresses"
	kubernetesHTTPRouteList = "/apis/gateway.networking.k8s.io/v1/namespaces/%s/httproutes"
)

// fakeKubernetesAPI serves a small, hand-built subset of the Kubernetes API.
// Everything is keyed by path so the test can assert exactly which reads the
// widget performs and which ones are denied.
type fakeKubernetesAPI struct {
	responses map[string]string
	denied    map[string]bool
	requests  []string
	auths     []string
}

func (f *fakeKubernetesAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.requests = append(f.requests, r.URL.Path)
	f.auths = append(f.auths, r.Header.Get("Authorization"))

	if f.denied[r.URL.Path] {
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, `{"kind":"Status","message":"forbidden"}`)
		return
	}

	body, ok := f.responses[r.URL.Path]
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	fmt.Fprint(w, body)
}

func ingressList(namespace string, ingressClassName string, rules ...string) string {
	return fmt.Sprintf(`{"items":[{
		"metadata":{
			"name":"web-%s",
			"namespace":%q,
			"annotations":{
				"nginx.ingress.kubernetes.io/auth-secret":"super-secret-value",
				"example.com/private-token":"do-not-render"
			}
		},
		"spec":{"ingressClassName":%q,"rules":[%s]}
	}]}`, namespace, namespace, ingressClassName, strings.Join(rules, ","))
}

func ingressRule(host string, paths ...string) string {
	var pathObjects []string
	for _, path := range paths {
		pathObjects = append(pathObjects, fmt.Sprintf(`{"path":%q,"pathType":"Prefix"}`, path))
	}

	return fmt.Sprintf(`{"host":%q,"http":{"paths":[%s]}}`, host, strings.Join(pathObjects, ","))
}

func newTestKubernetesWidget(t *testing.T, serverURL string, namespaces []string) *kubernetesDiscoveryWidget {
	t.Helper()

	widget := &kubernetesDiscoveryWidget{
		APIServer:        serverURL,
		Token:            "test-service-account-token",
		Namespaces:       namespaces,
		IncludeIngresses: boolPtr(true),
		IncludeGateways:  boolPtr(true),
	}

	if err := widget.initialize(); err != nil {
		t.Fatalf("initialize: %v", err)
	}

	return widget
}

func boolPtr(value bool) *bool {
	return &value
}

func linkURLs(widget *kubernetesDiscoveryWidget) []string {
	var urls []string
	for _, group := range widget.Groups {
		for _, link := range group.Links {
			urls = append(urls, link.URL)
		}
	}

	return urls
}

// The core scenario: two namespaces, one shared host with multiple paths, and
// only the configured classes allowed. Links must be complete, stable, and
// deduplicated regardless of the order the API returns objects in.
func TestKubernetesWidgetTwoNamespacesSameHostMultiplePaths(t *testing.T) {
	api := &fakeKubernetesAPI{responses: map[string]string{
		fmt.Sprintf(kubernetesNamespaceList, "prod"): ingressList("prod", "nginx",
			ingressRule("app.internal", "/", "/api"),
			`{"host":"admin.internal","http":{"paths":[{"path":"/","pathType":"Prefix"}]}}`,
		),
		fmt.Sprintf(kubernetesNamespaceList, "dev"): ingressList("dev", "nginx",
			ingressRule("app.internal", "/"),
			ingressRule("dev.internal", "/docs"),
		),
		// The ingress in this namespace uses a class we do not trust and must
		// produce no links at all.
		fmt.Sprintf(kubernetesNamespaceList, "legacy"): ingressList("legacy", "traefik",
			ingressRule("legacy.internal", "/"),
		),
	}}

	server := httptest.NewServer(api)
	defer server.Close()

	// "legacy" is intentionally requested too, to prove class filtering.
	widget := newTestKubernetesWidget(t, server.URL, []string{"prod", "dev", "legacy"})
	widget.IngressClasses = []string{"nginx"}
	widget.ingressClassNames = kubernetesClassSet(widget.IngressClasses)

	widget.update(context.Background())

	if widget.Error != nil {
		t.Fatalf("unexpected error: %v", widget.Error)
	}

	want := []string{
		// Grouped by namespace (dev before prod), then sorted by host and path.
		"https://app.internal/",     // dev; the prod duplicate is dropped
		"https://dev.internal/docs", // dev
		"https://admin.internal/",   // prod, sorted first by host
		"https://app.internal/api",  // prod, same host, different path
	}
	got := linkURLs(widget)

	if len(got) != len(want) {
		t.Fatalf("links = %v, want %v", got, want)
	}

	for i := range want {
		if got[i] != want[i] {
			t.Errorf("links[%d] = %q, want %q (all: %v)", i, got[i], want[i], got)
		}
	}

	for _, auth := range api.auths {
		if auth != "Bearer test-service-account-token" {
			t.Fatalf("unexpected Authorization header recorded: %q", auth)
		}
	}

	// Injecting the annotation secret into the groups must not be possible:
	// nothing derived from annotations is retained by the widget.
	rendered := string(widget.Render())
	for _, secret := range []string{"super-secret-value", "do-not-render", "test-service-account-token"} {
		if strings.Contains(rendered, secret) {
			t.Errorf("rendered widget leaked %q", secret)
		}
	}

	if len(widget.namespaceLinks["prod"]) != 3 {
		t.Errorf("prod links = %d, want 3", len(widget.namespaceLinks["prod"]))
	}
}

func TestKubernetesWidgetStableDedup(t *testing.T) {
	// Multiple rules for the same host, with the same path repeated, must
	// still collapse to one stable link set per refresh.
	api := &fakeKubernetesAPI{responses: map[string]string{
		fmt.Sprintf(kubernetesNamespaceList, "ns"): ingressList("ns", "nginx",
			ingressRule("app.internal", "/"),
			ingressRule("app.internal", "/a", "/"),
			ingressRule("app.internal", "/b", "/a"),
		),
	}}
	server := httptest.NewServer(api)
	defer server.Close()

	widget := newTestKubernetesWidget(t, server.URL, []string{"ns"})

	var previous []string
	for i := 0; i < 3; i++ {
		widget.update(context.Background())

		urls := linkURLs(widget)
		if len(previous) != 0 {
			if strings.Join(previous, ",") != strings.Join(urls, ",") {
				t.Fatalf("link set changed between identical refreshes: %v != %v", previous, urls)
			}
		}
		previous = urls
	}

	want := []string{"https://app.internal/", "https://app.internal/a", "https://app.internal/b"}
	if strings.Join(previous, ",") != strings.Join(want, ",") {
		t.Errorf("links = %v, want %v", previous, want)
	}
}

// A 403 must keep the previous links and flag the widget with an error.
func TestKubernetesWidgetRBACDeniedKeepsPreviousResult(t *testing.T) {
	deniedPath := fmt.Sprintf(kubernetesNamespaceList, "private")
	api := &fakeKubernetesAPI{
		responses: map[string]string{
			fmt.Sprintf(kubernetesNamespaceList, "public"): ingressList("public", "nginx",
				ingressRule("public.internal", "/"),
			),
			deniedPath: ingressList("private", "nginx",
				ingressRule("private.internal", "/secret"),
			),
		},
	}

	server := httptest.NewServer(api)
	defer server.Close()

	widget := newTestKubernetesWidget(t, server.URL, []string{"public", "private"})
	widget.IncludeGateways = boolPtr(false)

	// First read succeeds, both namespaces produce links.
	widget.update(context.Background())

	if widget.Error != nil {
		t.Fatalf("first update: unexpected error: %v", widget.Error)
	}

	if len(widget.Groups) != 2 {
		t.Fatalf("first update groups = %d, want 2", len(widget.Groups))
	}

	beforeURLs := linkURLs(widget)

	// Now RBAC is revoked for the private namespace.
	api.denied = map[string]bool{deniedPath: true}
	widget.update(context.Background())

	if widget.Error == nil {
		t.Fatal("expected an error after the 403")
	}

	if !strings.Contains(widget.Error.Error(), "RBAC") {
		t.Errorf("error = %q, want it to mention RBAC", widget.Error)
	}

	if !widget.ContentAvailable {
		t.Error("ContentAvailable = false, want true so the last good links stay visible")
	}

	afterURLs := linkURLs(widget)
	if len(afterURLs) != len(beforeURLs) {
		t.Fatalf("links after 403 = %v, want previous %v", afterURLs, beforeURLs)
	}

	for i := range beforeURLs {
		if afterURLs[i] != beforeURLs[i] {
			t.Errorf("link %d changed after 403: %q != %q", i, afterURLs[i], beforeURLs[i])
		}
	}

	// The public namespace must still refresh normally on the next cycle.
	api.responses[fmt.Sprintf(kubernetesNamespaceList, "public")] = ingressList("public", "nginx",
		ingressRule("public.internal", "/"),
		ingressRule("public-2.internal", "/"),
	)

	widget.update(context.Background())

	if widget.Error == nil {
		t.Fatal("expected the 403 to keep the widget flagged")
	}

	urls := linkURLs(widget)
	found := false
	for _, url := range urls {
		if url == "https://public-2.internal/" {
			found = true
		}
	}

	if !found {
		t.Errorf("refreshed public links missing from %v", urls)
	}

	// Once RBAC is restored the error clears and the private namespace
	// updates to its real content.
	api.denied = nil
	widget.update(context.Background())

	if widget.Error != nil {
		t.Fatalf("update after restoring RBAC: unexpected error: %v", widget.Error)
	}
}

func TestKubernetesWidgetGatewayRoutes(t *testing.T) {
	namespace := "prod"
	gwPath := fmt.Sprintf("/apis/gateway.networking.k8s.io/v1/namespaces/%s/gateways", namespace)
	routePath := fmt.Sprintf(kubernetesHTTPRouteList, namespace)

	api := &fakeKubernetesAPI{responses: map[string]string{
		gwPath: `{"items":[{
			"metadata":{"name":"edge","namespace":"prod"},
			"spec":{"gatewayClassName":"allowed","listeners":[
				{"hostname":"gateway.internal","port":443,"protocol":"HTTPS"}
			]}
		},{
			"metadata":{"name":"untrusted","namespace":"prod"},
			"spec":{"gatewayClassName":"other","listeners":[
				{"hostname":"untrusted.internal","port":80,"protocol":"HTTP"}
			]}
		}]}`,
		routePath: `{"items":[{
			"metadata":{"name":"api","namespace":"prod"},
			"spec":{
				"parentRefs":[{"name":"edge","kind":"Gateway"}],
				"rules":[
					{"matches":[{"path":{"type":"PathPrefix","value":"/v1"}}]},
					{"matches":[{"path":{"type":"PathPrefix","value":"/v2"}}]}
				]
			}
		},{
			"metadata":{"name":"untrusted-route","namespace":"prod"},
			"spec":{"parentRefs":[{"name":"untrusted","kind":"Gateway"}],"rules":[{}]}
		}]}`,
	}}

	server := httptest.NewServer(api)
	defer server.Close()

	widget := newTestKubernetesWidget(t, server.URL, []string{namespace})
	widget.IncludeIngresses = boolPtr(false)
	widget.GatewayClasses = []string{"allowed"}
	widget.gatewayClassNames = kubernetesClassSet(widget.GatewayClasses)

	widget.update(context.Background())

	if widget.Error != nil {
		t.Fatalf("unexpected error: %v", widget.Error)
	}

	// The route has no hostnames and inherits them from the allowed listener.
	// The untrusted route is excluded because its Gateway class is filtered.
	want := []string{"https://gateway.internal/v1", "https://gateway.internal/v2"}
	got := linkURLs(widget)

	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("links = %v, want %v", got, want)
	}
}

func TestKubernetesWidgetDeletedResourcesDisappearOnRefresh(t *testing.T) {
	path := fmt.Sprintf(kubernetesNamespaceList, "ns")
	api := &fakeKubernetesAPI{responses: map[string]string{
		path: ingressList("ns", "nginx",
			ingressRule("a.internal", "/"),
			ingressRule("b.internal", "/"),
		),
	}}

	server := httptest.NewServer(api)
	defer server.Close()

	widget := newTestKubernetesWidget(t, server.URL, []string{"ns"})
	widget.IncludeGateways = boolPtr(false)

	widget.update(context.Background())

	if len(linkURLs(widget)) != 2 {
		t.Fatalf("first update links = %v, want 2", linkURLs(widget))
	}

	// Deleting one host must remove exactly that link on the next refresh.
	api.responses[path] = ingressList("ns", "nginx", ingressRule("a.internal", "/"))
	widget.update(context.Background())

	want := []string{"https://a.internal/"}
	if strings.Join(linkURLs(widget), ",") != strings.Join(want, ",") {
		t.Errorf("links after delete = %v, want %v", linkURLs(widget), want)
	}

	// Deleting the Ingress entirely must clear the namespace's links.
	api.responses[path] = `{"items":[]}`
	widget.update(context.Background())

	if len(linkURLs(widget)) != 0 {
		t.Errorf("links after deleting the ingress = %v, want none", linkURLs(widget))
	}
}

func TestKubernetesWidgetMissingGatewayAPIIsNotAnError(t *testing.T) {
	server := httptest.NewServer(&fakeKubernetesAPI{responses: map[string]string{
		fmt.Sprintf(kubernetesNamespaceList, "ns"): ingressList("ns", "nginx",
			ingressRule("app.internal", "/"),
		),
	}})
	defer server.Close()

	widget := newTestKubernetesWidget(t, server.URL, []string{"ns"})
	widget.update(context.Background())

	if widget.Error != nil {
		t.Fatalf("a cluster without the Gateway API must not produce an error: %v", widget.Error)
	}

	if len(linkURLs(widget)) != 1 {
		t.Errorf("links = %v, want 1", linkURLs(widget))
	}
}

func TestKubernetesWidgetInitializeRejectsBadConfig(t *testing.T) {
	tests := []struct {
		name    string
		modify  func(*kubernetesDiscoveryWidget)
		wantErr bool
	}{
		{"no namespaces", func(w *kubernetesDiscoveryWidget) { w.Namespaces = nil }, true},
		{"invalid namespace", func(w *kubernetesDiscoveryWidget) { w.Namespaces = []string{"Bad_NS"} }, true},
		{"invalid api server", func(w *kubernetesDiscoveryWidget) { w.APIServer = "ftp://example" }, true},
		{"credentials in api server", func(w *kubernetesDiscoveryWidget) { w.APIServer = "https://user:pass@example.com" }, true},
		{"valid http api server", func(w *kubernetesDiscoveryWidget) { w.APIServer = "http://example.com" }, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			widget := &kubernetesDiscoveryWidget{Namespaces: []string{"ns"}, Token: "token"}
			tt.modify(widget)

			err := widget.initialize()
			if tt.wantErr && err == nil {
				t.Error("expected an error")
			}
			if !tt.wantErr && err != nil {
				t.Errorf("unexpected error: %v", err)
			}
		})
	}
}

func TestKubernetesWidgetDoesNotAdvertiseTokenInTemplate(t *testing.T) {
	// Rendering must go through the view struct rather than the widget itself
	// so the token field is never available to the template. This test pins
	// the observable behavior: the secret must not appear in output even if
	// it is set to an obvious marker.
	widget := &kubernetesDiscoveryWidget{
		APIServer:  "https://example.com",
		Token:      "SECRET-MARKER-123",
		Namespaces: []string{"ns"},
	}
	if err := widget.initialize(); err != nil {
		t.Fatal(err)
	}

	widget.Groups = []kubernetesLinkGroup{{
		Title: "ns",
		Links: []kubernetesLink{{Title: "app", URL: "https://app.internal/"}},
	}}
	widget.ContentAvailable = true

	rendered := string(widget.Render())
	if strings.Contains(rendered, "SECRET-MARKER-123") {
		t.Error("rendered widget leaked the token")
	}

	if !strings.Contains(rendered, "https://app.internal/") {
		t.Error("rendered widget is missing the discovered link")
	}
}
