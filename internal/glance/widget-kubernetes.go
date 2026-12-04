package glance

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"
)

var kubernetesWidgetTemplate = mustParseTemplate("kubernetes.html", "widget-base.html")

const (
	kubernetesDefaultAPIServer = "https://kubernetes.default.svc"
	kubernetesDefaultTokenFile = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	kubernetesDefaultCAFile    = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
	kubernetesRequestTimeout   = 10 * time.Second
	kubernetesResponseMaxBytes = 8 << 20
)

const (
	kubernetesIngressAPIPath = "/apis/networking.k8s.io/v1"
	kubernetesGatewayAPIPath = "/apis/gateway.networking.k8s.io/v1"
)

var (
	kubernetesNamespacePattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)
	kubernetesHostnamePattern  = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$`)
)

// errKubernetesResourceNotFound is returned when an API endpoint or API group is
// not served by the cluster. This is not an error for the widget because a
// cluster that does not have the Gateway API installed is perfectly valid.
var errKubernetesResourceNotFound = errors.New("kubernetes resource not found")

type kubernetesDiscoveryWidget struct {
	widgetBase `yaml:",inline"`

	APIServer             string   `yaml:"api-server"`
	Token                 string   `yaml:"token"`
	TokenFile             string   `yaml:"token-file"`
	CAFile                string   `yaml:"ca-file"`
	InsecureSkipTLSVerify bool     `yaml:"insecure-skip-tls-verify"`
	Namespaces            []string `yaml:"namespaces"`
	IngressClasses        []string `yaml:"ingress-classes"`
	GatewayClasses        []string `yaml:"gateway-classes"`
	IncludeIngresses      *bool    `yaml:"include-ingresses"`
	IncludeGateways       *bool    `yaml:"include-gateways"`
	Scheme                string   `yaml:"scheme"`

	// Groups contains only data derived from the host and path fields of the
	// discovered resources. In particular it never contains bearer tokens or
	// annotations, so rendering it cannot leak either.
	Groups []kubernetesLinkGroup `yaml:"-"`

	baseURL           string                      `yaml:"-"`
	namespaceLinks    map[string][]kubernetesLink `yaml:"-"`
	ingressClassNames map[string]struct{}         `yaml:"-"`
	gatewayClassNames map[string]struct{}         `yaml:"-"`
}

func (widget *kubernetesDiscoveryWidget) initialize() error {
	widget.withTitle("Kubernetes").withCacheDuration(5 * time.Minute)

	if widget.TokenFile == "" {
		widget.TokenFile = kubernetesDefaultTokenFile
	}

	if widget.CAFile == "" {
		widget.CAFile = kubernetesDefaultCAFile
	}

	if widget.Scheme == "" {
		widget.Scheme = "https"
	}

	widget.Scheme = strings.ToLower(strings.TrimSpace(widget.Scheme))
	if widget.Scheme != "http" && widget.Scheme != "https" {
		return fmt.Errorf("scheme must be either http or https")
	}

	namespaces, err := normalizeKubernetesNamespaces(widget.Namespaces)
	if err != nil {
		return err
	}

	if len(namespaces) == 0 {
		return errors.New("namespaces is required and must contain at least one namespace")
	}

	widget.Namespaces = namespaces

	widget.ingressClassNames = kubernetesClassSet(widget.IngressClasses)
	widget.gatewayClassNames = kubernetesClassSet(widget.GatewayClasses)

	baseURL, err := normalizeKubernetesAPIServer(widget.APIServer)
	if err != nil {
		return err
	}

	widget.baseURL = baseURL
	widget.namespaceLinks = make(map[string][]kubernetesLink)

	return nil
}

func (widget *kubernetesDiscoveryWidget) wantsIngresses() bool {
	return widget.IncludeIngresses == nil || *widget.IncludeIngresses
}

func (widget *kubernetesDiscoveryWidget) wantsGateways() bool {
	return widget.IncludeGateways == nil || *widget.IncludeGateways
}

func (widget *kubernetesDiscoveryWidget) update(ctx context.Context) {
	// On any failure the links of the affected namespaces are retained below,
	// which is what keeps the last successful result visible during an RBAC
	// denial or a transient API failure.
	namespaceLinks := make(map[string][]kubernetesLink, len(widget.Namespaces))
	for _, namespace := range widget.Namespaces {
		namespaceLinks[namespace] = widget.namespaceLinks[namespace]
	}

	client, err := widget.newHTTPClient()
	if err != nil {
		widget.finishUpdate(namespaceLinks, []error{err})
		return
	}

	token, err := widget.resolveToken()
	if err != nil {
		widget.finishUpdate(namespaceLinks, []error{err})
		return
	}

	var errs []error

	for _, namespace := range widget.Namespaces {
		links, err := widget.fetchNamespaceLinks(ctx, client, token, namespace)
		if err != nil {
			errs = append(errs, err)

			// Prefer the previous result for this namespace. If this is the
			// first update and nothing was cached, show whatever portion of
			// the namespace could still be read successfully.
			if previous, exists := widget.namespaceLinks[namespace]; exists {
				namespaceLinks[namespace] = previous
			} else {
				namespaceLinks[namespace] = links
			}

			continue
		}

		namespaceLinks[namespace] = links
	}

	widget.finishUpdate(namespaceLinks, errs)
}

func (widget *kubernetesDiscoveryWidget) finishUpdate(namespaceLinks map[string][]kubernetesLink, errs []error) {
	combined := make([]error, 0, len(errs))
	for _, err := range errs {
		if err != nil {
			combined = append(combined, err)
		}
	}

	widget.namespaceLinks = namespaceLinks
	widget.Groups = buildKubernetesLinkGroups(namespaceLinks)

	if len(combined) > 0 {
		// ContentAvailable being true while Error is set is what renders the
		// major error indicator next to the title while still showing the
		// retained link list.
		widget.ContentAvailable = len(widget.Groups) > 0
		widget.withError(combineKubernetesErrors(combined))
		widget.withNotice(nil)
		widget.scheduleEarlyUpdate()
		return
	}

	widget.withError(nil)
	widget.withNotice(nil)
	widget.scheduleNextUpdate()
}

func (widget *kubernetesDiscoveryWidget) resolveToken() (string, error) {
	if token := strings.TrimSpace(widget.Token); token != "" {
		return token, nil
	}

	contents, err := os.ReadFile(widget.TokenFile)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			// Running outside a cluster (or with a deliberately anonymous
			// API server) has no service account token. Let the API decide.
			return "", nil
		}

		return "", fmt.Errorf("reading token file %s: %v", widget.TokenFile, err)
	}

	return strings.TrimSpace(string(contents)), nil
}

func (widget *kubernetesDiscoveryWidget) newHTTPClient() (*http.Client, error) {
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}

	if widget.InsecureSkipTLSVerify {
		tlsConfig.InsecureSkipVerify = true
	} else if widget.CAFile != "" {
		certificate, err := os.ReadFile(widget.CAFile)
		if err != nil {
			if !errors.Is(err, fs.ErrNotExist) {
				return nil, fmt.Errorf("reading CA file %s: %v", widget.CAFile, err)
			}
		} else {
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(certificate) {
				return nil, fmt.Errorf("CA file %s contains no valid certificates", widget.CAFile)
			}
			tlsConfig.RootCAs = pool
		}
	}

	return &http.Client{
		Timeout: kubernetesRequestTimeout,
		Transport: &http.Transport{
			TLSClientConfig: tlsConfig,
			Proxy:           http.ProxyFromEnvironment,
		},
	}, nil
}

func (widget *kubernetesDiscoveryWidget) fetchNamespaceLinks(
	ctx context.Context,
	client requestDoer,
	token string,
	namespace string,
) ([]kubernetesLink, error) {
	var links []kubernetesLink
	var errs []error

	var gateways []kubernetesGateway
	var gatewaysOK bool

	if widget.wantsGateways() {
		resourcePath := kubernetesGatewayAPIPath + "/namespaces/" + url.PathEscape(namespace) + "/gateways"
		description := fmt.Sprintf("namespace %q gateways", namespace)

		items, err := getKubernetesList[kubernetesGateway](ctx, client, widget.baseURL, token, resourcePath, description)
		switch {
		case errors.Is(err, errKubernetesResourceNotFound):
			// The Gateway API is not installed.
		case err != nil:
			errs = append(errs, err)
		default:
			gateways = items
			gatewaysOK = true
		}
	}

	if widget.wantsIngresses() {
		resourcePath := kubernetesIngressAPIPath + "/namespaces/" + url.PathEscape(namespace) + "/ingresses"
		description := fmt.Sprintf("namespace %q ingresses", namespace)

		items, err := getKubernetesList[kubernetesIngress](ctx, client, widget.baseURL, token, resourcePath, description)
		switch {
		case errors.Is(err, errKubernetesResourceNotFound):
			// No Ingress API. That is unusual but not fatal.
		case err != nil:
			errs = append(errs, err)
		default:
			for i := range items {
				links = append(links, kubernetesIngressToLinks(namespace, widget.Scheme, &items[i], widget.ingressClassNames)...)
			}
		}
	}

	if widget.wantsGateways() && gatewaysOK {
		resourcePath := kubernetesGatewayAPIPath + "/namespaces/" + url.PathEscape(namespace) + "/httproutes"
		description := fmt.Sprintf("namespace %q httproutes", namespace)

		routes, err := getKubernetesList[kubernetesHTTPRoute](ctx, client, widget.baseURL, token, resourcePath, description)
		switch {
		case errors.Is(err, errKubernetesResourceNotFound):
			// The Gateway API is not installed.
		case err != nil:
			errs = append(errs, err)
		default:
			links = append(links, kubernetesGatewayToLinks(namespace, widget.Scheme, gateways, routes, widget.gatewayClassNames)...)
		}
	}

	if len(errs) > 0 {
		return links, combineKubernetesErrors(errs)
	}

	return links, nil
}

func (widget *kubernetesDiscoveryWidget) Render() template.HTML {
	// Deliberately render a view that does not contain the bearer token field
	// of the widget struct.
	view := &kubernetesDiscoveryView{
		widgetBase: &widget.widgetBase,
		Groups:     widget.Groups,
	}

	return widget.renderTemplate(view, kubernetesWidgetTemplate)
}

type kubernetesDiscoveryView struct {
	*widgetBase
	Groups []kubernetesLinkGroup
}

type kubernetesLink struct {
	Title       string
	URL         string
	Description string
	Host        string
	Path        string
}

type kubernetesLinkGroup struct {
	Title string
	Links []kubernetesLink
}

type kubernetesListResponse[T any] struct {
	Items []T `json:"items"`
}

type kubernetesIngress struct {
	// Annotations are intentionally not decoded into this struct. They can
	// contain secrets (for example auth annotations) and are never rendered.
	Metadata struct {
		Name      string `json:"name"`
		Namespace string `json:"namespace"`
	} `json:"metadata"`
	Spec struct {
		IngressClassName string `json:"ingressClassName"`
		TLS              []struct {
			Hosts []string `json:"hosts"`
		} `json:"tls"`
		Rules []struct {
			Host string `json:"host"`
			HTTP struct {
				Paths []struct {
					Path     string `json:"path"`
					PathType string `json:"pathType"`
				} `json:"paths"`
			} `json:"http"`
		} `json:"rules"`
	} `json:"spec"`
}

type kubernetesGateway struct {
	Metadata struct {
		Name      string `json:"name"`
		Namespace string `json:"namespace"`
	} `json:"metadata"`
	Spec struct {
		GatewayClassName string `json:"gatewayClassName"`
		Listeners        []struct {
			Hostname string `json:"hostname"`
			Port     int    `json:"port"`
			Protocol string `json:"protocol"`
		} `json:"listeners"`
	} `json:"spec"`
}

type kubernetesHTTPRoute struct {
	Metadata struct {
		Name      string `json:"name"`
		Namespace string `json:"namespace"`
	} `json:"metadata"`
	Spec struct {
		Hostnames  []string `json:"hostnames"`
		ParentRefs []struct {
			Group     *string `json:"group"`
			Kind      *string `json:"kind"`
			Namespace *string `json:"namespace"`
			Name      string  `json:"name"`
		} `json:"parentRefs"`
		Rules []struct {
			Matches []struct {
				Path struct {
					Type  string `json:"type"`
					Value string `json:"value"`
				} `json:"path"`
			} `json:"matches"`
		} `json:"rules"`
	} `json:"spec"`
}

// kubernetesIngressToLinks extracts only hosts and paths. Annotations are not
// read at all: in particular nginx-style annotations may contain credentials
// or other values which must never reach the page.
func kubernetesIngressToLinks(
	namespace string,
	scheme string,
	ingress *kubernetesIngress,
	allowedClasses map[string]struct{},
) []kubernetesLink {
	if len(allowedClasses) > 0 {
		if _, allowed := allowedClasses[ingress.Spec.IngressClassName]; !allowed {
			return nil
		}
	}

	className := ingress.Spec.IngressClassName
	description := fmt.Sprintf("Ingress %s", ingress.Metadata.Name)
	if className != "" {
		description += fmt.Sprintf(" (class %s)", className)
	}

	var links []kubernetesLink

	for _, rule := range ingress.Spec.Rules {
		host, ok := normalizeKubernetesHostname(rule.Host)
		if !ok {
			// A rule without a host has no directly addressable URL.
			continue
		}

		for _, path := range rule.HTTP.Paths {
			links = append(links, newKubernetesLink(scheme, host, path.Path, description))
		}
	}

	return links
}

func kubernetesGatewayToLinks(
	namespace string,
	scheme string,
	gateways []kubernetesGateway,
	routes []kubernetesHTTPRoute,
	allowedClasses map[string]struct{},
) []kubernetesLink {
	type gatewayInfo struct {
		namespace string
		name      string
		hostnames []string
	}

	gatewaysByName := make(map[string]gatewayInfo, len(gateways))

	for i := range gateways {
		gateway := &gateways[i]

		if len(allowedClasses) > 0 {
			if _, allowed := allowedClasses[gateway.Spec.GatewayClassName]; !allowed {
				continue
			}
		}

		info := gatewayInfo{
			namespace: gateway.Metadata.Namespace,
			name:      gateway.Metadata.Name,
		}

		if info.namespace == "" {
			info.namespace = namespace
		}

		for _, listener := range gateway.Spec.Listeners {
			host, ok := normalizeKubernetesHostname(listener.Hostname)
			if ok {
				info.hostnames = append(info.hostnames, host)
			}
		}

		gatewaysByName[info.namespace+"/"+info.name] = info
	}

	var links []kubernetesLink

	for i := range routes {
		route := &routes[i]

		routeNamespace := route.Metadata.Namespace
		if routeNamespace == "" {
			routeNamespace = namespace
		}

		// Only routes attached to an allowed Gateway are eligible. Without a
		// resolved Gateway the class of the route cannot be verified.
		var matchedGateways []gatewayInfo
		for _, parentRef := range route.Spec.ParentRefs {
			group := "gateway.networking.k8s.io"
			if parentRef.Group != nil && *parentRef.Group != "" {
				group = *parentRef.Group
			}

			kind := "Gateway"
			if parentRef.Kind != nil && *parentRef.Kind != "" {
				kind = *parentRef.Kind
			}

			if group != "gateway.networking.k8s.io" || kind != "Gateway" || parentRef.Name == "" {
				continue
			}

			refNamespace := routeNamespace
			if parentRef.Namespace != nil && *parentRef.Namespace != "" {
				refNamespace = *parentRef.Namespace
			}

			if gateway, exists := gatewaysByName[refNamespace+"/"+parentRef.Name]; exists {
				matchedGateways = append(matchedGateways, gateway)
			}
		}

		if len(matchedGateways) == 0 {
			continue
		}

		gatewayNames := make([]string, 0, len(matchedGateways))
		for _, gateway := range matchedGateways {
			gatewayNames = append(gatewayNames, gateway.name)
		}
		sort.Strings(gatewayNames)

		description := fmt.Sprintf("HTTPRoute %s (Gateway %s)", route.Metadata.Name, strings.Join(gatewayNames, ", "))

		hosts := make([]string, 0, len(route.Spec.Hostnames))
		for _, routeHost := range route.Spec.Hostnames {
			if host, ok := normalizeKubernetesHostname(routeHost); ok {
				hosts = append(hosts, host)
			}
		}

		// HTTPRoutes may omit hostnames and inherit them from the listener
		// hostnames of the Gateway they are attached to.
		if len(hosts) == 0 {
			var listenerHosts []string
			for _, gateway := range matchedGateways {
				listenerHosts = append(listenerHosts, gateway.hostnames...)
			}

			hosts = append(hosts, listenerHosts...)
		}

		if len(hosts) == 0 {
			continue
		}

		for _, rule := range route.Spec.Rules {
			paths := make([]string, 0, len(rule.Matches))

			for _, match := range rule.Matches {
				path := match.Path.Value
				if strings.TrimSpace(path) == "" {
					path = "/"
				}
				paths = append(paths, path)
			}

			if len(paths) == 0 {
				paths = append(paths, "/")
			}

			for _, host := range hosts {
				for _, path := range paths {
					links = append(links, newKubernetesLink(scheme, host, path, description))
				}
			}
		}
	}

	return links
}

func newKubernetesLink(scheme, host, path, description string) kubernetesLink {
	path = normalizeKubernetesPath(path)

	linkURL := (&url.URL{
		Scheme: scheme,
		Host:   host,
		Path:   path,
	}).String()

	return kubernetesLink{
		Title:       kubernetesLinkTitle(host, path),
		URL:         linkURL,
		Description: description,
		Host:        host,
		Path:        path,
	}
}

func kubernetesLinkTitle(host, path string) string {
	if path == "/" {
		return host
	}

	return host + path
}

func normalizeKubernetesHostname(hostname string) (string, bool) {
	hostname = strings.ToLower(strings.TrimSpace(hostname))

	// Wildcard hostnames are not directly addressable, so they are not links.
	if hostname == "" || len(hostname) > 253 || strings.Contains(hostname, "*") {
		return "", false
	}

	if !kubernetesHostnamePattern.MatchString(hostname) {
		return "", false
	}

	return hostname, true
}

func normalizeKubernetesPath(path string) string {
	path = strings.TrimSpace(path)
	if path == "" {
		return "/"
	}

	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}

	return path
}

// buildKubernetesLinkGroups sorts by namespace, host, and path before
// deduplicating by URL. The result therefore only changes when the discovered
// resources change, not when the API returns objects in a different order.
func buildKubernetesLinkGroups(namespaceLinks map[string][]kubernetesLink) []kubernetesLinkGroup {
	namespaces := make([]string, 0, len(namespaceLinks))
	for namespace := range namespaceLinks {
		namespaces = append(namespaces, namespace)
	}
	sort.Strings(namespaces)

	seenURLs := make(map[string]struct{})
	groups := make([]kubernetesLinkGroup, 0, len(namespaces))

	for _, namespace := range namespaces {
		links := append([]kubernetesLink(nil), namespaceLinks[namespace]...)

		sort.SliceStable(links, func(i, j int) bool {
			if links[i].Host != links[j].Host {
				return links[i].Host < links[j].Host
			}
			if links[i].Path != links[j].Path {
				return links[i].Path < links[j].Path
			}
			if links[i].Description != links[j].Description {
				return links[i].Description < links[j].Description
			}
			return links[i].URL < links[j].URL
		})

		group := kubernetesLinkGroup{Title: namespace}

		for i := range links {
			if _, exists := seenURLs[links[i].URL]; exists {
				continue
			}
			seenURLs[links[i].URL] = struct{}{}
			group.Links = append(group.Links, links[i])
		}

		if len(group.Links) > 0 {
			groups = append(groups, group)
		}
	}

	return groups
}

func normalizeKubernetesNamespaces(namespaces []string) ([]string, error) {
	normalized := make([]string, 0, len(namespaces))
	seen := make(map[string]struct{}, len(namespaces))

	for _, namespace := range namespaces {
		namespace = strings.TrimSpace(namespace)
		if namespace == "" {
			continue
		}

		if len(namespace) > 63 || !kubernetesNamespacePattern.MatchString(namespace) {
			return nil, fmt.Errorf("invalid namespace %q", namespace)
		}

		if _, exists := seen[namespace]; exists {
			continue
		}

		seen[namespace] = struct{}{}
		normalized = append(normalized, namespace)
	}

	sort.Strings(normalized)

	return normalized, nil
}

func kubernetesClassSet(classes []string) map[string]struct{} {
	if len(classes) == 0 {
		return nil
	}

	set := make(map[string]struct{}, len(classes))
	for _, class := range classes {
		class = strings.TrimSpace(class)
		if class != "" {
			set[class] = struct{}{}
		}
	}

	if len(set) == 0 {
		return nil
	}

	return set
}

func normalizeKubernetesAPIServer(apiServer string) (string, error) {
	apiServer = strings.TrimSpace(apiServer)
	if apiServer == "" {
		apiServer = kubernetesDefaultAPIServer
	}

	parsed, err := url.Parse(apiServer)
	if err != nil {
		return "", fmt.Errorf("parsing api-server: %v", err)
	}

	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return "", fmt.Errorf("api-server must use http or https")
	}

	if parsed.Host == "" {
		return "", fmt.Errorf("api-server must include a host")
	}

	if parsed.User != nil {
		// Credentials in the URL would end up in errors and potentially in
		// logs, use the token property instead.
		return "", fmt.Errorf("api-server must not contain user credentials")
	}

	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", fmt.Errorf("api-server must not contain a query or fragment")
	}

	parsed.Path = strings.TrimRight(parsed.Path, "/")
	parsed.RawPath = ""

	return parsed.String(), nil
}

func getKubernetesList[T any](
	ctx context.Context,
	client requestDoer,
	baseURL string,
	token string,
	resourcePath string,
	description string,
) ([]T, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+resourcePath, nil)
	if err != nil {
		return nil, fmt.Errorf("%s: creating request: %v", description, err)
	}

	request.Header.Set("Accept", "application/json")
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}

	response, err := client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("%s: %v", description, err)
	}
	defer response.Body.Close()

	if response.StatusCode == http.StatusNotFound {
		return nil, errKubernetesResourceNotFound
	}

	if response.StatusCode == http.StatusForbidden || response.StatusCode == http.StatusUnauthorized {
		return nil, fmt.Errorf(
			"%s: RBAC denied the read-only request (HTTP %s)",
			description,
			response.Status,
		)
	}

	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: unexpected status %s", description, response.Status)
	}

	var list kubernetesListResponse[T]
	decoder := json.NewDecoder(io.LimitReader(response.Body, kubernetesResponseMaxBytes))

	if err := decoder.Decode(&list); err != nil {
		return nil, fmt.Errorf("%s: decoding response: %v", description, err)
	}

	return list.Items, nil
}

func combineKubernetesErrors(errs []error) error {
	messages := make([]string, 0, len(errs))

	for _, err := range errs {
		if err == nil {
			continue
		}

		message, _ := limitStringLength(err.Error(), 512)
		messages = append(messages, message)
	}

	if len(messages) == 0 {
		return nil
	}

	return errors.New(strings.Join(messages, "; "))
}
