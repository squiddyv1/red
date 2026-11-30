package db

import "strconv"

// assetParentFields is the subset of an asset row that decides its parent. Both
// the coverage graph and the finding asset tree feed their scanned values here,
// so the hierarchy rule has exactly one definition.
type assetParentFields struct {
	Kind       string
	Domain     string
	RootDomain string
	IP         string
	URL        string
	Port       int
	CompanyID  int64
}

// assetParentIndex maps the natural host keys of the assets a builder holds to
// their node keys. A key is present only when that view has such a node, so
// parentOf never returns a parent that does not exist in that view.
type assetParentIndex struct {
	rootByDomain  map[string]string // root domain      → node key
	subByDomain   map[string]string // subdomain        → node key
	ipByAddr      map[string]string // ip literal       → node key
	svcByHost     map[string]string // service host     → node key
	svcByHostPort map[string]string // service host|port → node key
	companyByID   map[int64]string  // company id       → node key
}

func newAssetParentIndex() *assetParentIndex {
	return &assetParentIndex{
		rootByDomain:  map[string]string{},
		subByDomain:   map[string]string{},
		ipByAddr:      map[string]string{},
		svcByHost:     map[string]string{},
		svcByHostPort: map[string]string{},
		companyByID:   map[int64]string{},
	}
}

// add indexes one node of the view.
func (i *assetParentIndex) add(key string, a assetParentFields) {
	switch a.Kind {
	case "root_domain":
		if a.Domain != "" {
			i.rootByDomain[a.Domain] = key
		}
	case "subdomain":
		if a.Domain != "" {
			i.subByDomain[a.Domain] = key
		}
	case "ip":
		if a.IP != "" {
			i.ipByAddr[a.IP] = key
		}
	case "service":
		if host, port := resolveHostPort(a.Domain, a.URL, a.IP, a.Port); host != "" {
			i.svcByHost[host] = key
			i.svcByHostPort[host+"|"+strconv.Itoa(port)] = key
		}
	case "company":
		if a.CompanyID > 0 {
			i.companyByID[a.CompanyID] = key
		}
	}
}

// parentOf is the single definition of the asset hierarchy rule:
//
//   - subdomain → its root_domain
//   - service   → subdomain, then ip, then root_domain; the asset's own domain
//     is tried before the resolved host (URL host / IP)
//   - endpoint  → service on the same host:port or host, then the service rule
//   - root_domain / ip / app → company
//
// A subdomain is preferred over an IP and root_domain is the fallback, matching
// the documented chain (domain → subdomain → service → endpoint).
func (i *assetParentIndex) parentOf(a assetParentFields) string {
	host, port := resolveHostPort(a.Domain, a.URL, a.IP, a.Port)
	switch a.Kind {
	case "subdomain":
		return i.firstOf(i.rootByDomain[a.RootDomain])
	case "service":
		return i.firstOf(
			i.subByDomain[a.Domain], i.subByDomain[host],
			i.ipByAddr[a.IP], i.ipByAddr[host],
			i.rootByDomain[a.RootDomain], i.rootByDomain[host])
	case "endpoint":
		return i.firstOf(
			i.svcByHostPort[host+"|"+strconv.Itoa(port)], i.svcByHost[host],
			i.subByDomain[a.Domain], i.subByDomain[host],
			i.ipByAddr[a.IP], i.ipByAddr[host],
			i.rootByDomain[a.RootDomain], i.rootByDomain[host])
	case "root_domain", "ip", "app":
		return i.companyByID[a.CompanyID]
	}
	return ""
}

func (i *assetParentIndex) firstOf(keys ...string) string {
	for _, k := range keys {
		if k != "" {
			return k
		}
	}
	return ""
}

// resolveHostPort returns the (host, port) a service / endpoint hangs off — the
// domain if set, otherwise the URL host, otherwise the IP.
func resolveHostPort(domain, rawURL, ip string, port int) (string, int) {
	host := domain
	if host == "" && rawURL != "" {
		h, p, _ := parseURL(normalizeURL(rawURL))
		host = h
		if port == 0 {
			port = p
		}
	}
	if host == "" {
		host = ip
	}
	return host, port
}

func (n *CoverageGraphNode) parentFields() assetParentFields {
	return assetParentFields{
		Kind: n.Kind, Domain: n.Domain, RootDomain: n.RootDomain, IP: n.IP,
		URL: n.URL, Port: n.Port, CompanyID: n.CompanyID,
	}
}

func (a *assetRow) parentFields() assetParentFields {
	return assetParentFields{
		Kind: a.kind, Domain: a.domain, RootDomain: a.rootDomain, IP: a.ip,
		URL: a.url, Port: a.port, CompanyID: a.companyID,
	}
}
