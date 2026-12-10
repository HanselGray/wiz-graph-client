// SPDX-License-Identifier: Apache-2.0

package preset

import (
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/HanselGray/wiz-graph-client/internal/sanitize"
)

// The enum values below were read from the Wiz schema.  A value Wiz adds later is refused here until it is added to the list.
var (
	severities  = []string{"INFORMATIONAL", "LOW", "MEDIUM", "HIGH", "CRITICAL"}
	vulnSevs    = []string{"NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"}
	statuses    = []string{"OPEN", "IN_PROGRESS", "RESOLVED", "REJECTED"}
	issueTypes  = []string{"TOXIC_COMBINATION", "THREAT_DETECTION", "CLOUD_CONFIGURATION", "ATTACK_SURFACE", "RISK_TOXIC_COMBINATION", "RISK_AGENT"}
	boolWords   = []string{"true", "false"}
	statusWords = append(append([]string{}, statuses...), "any")
	// clouds is a subset of the CloudProvider and CloudPlatform enums: the platforms that host infrastructure.  The full enums also
	// hold hundreds of SaaS connectors.
	clouds = []string{"AWS", "Azure", "GCP", "OCI", "Alibaba", "vSphere", "OpenStack", "OpenShift", "Kubernetes", "Linode", "IBM", "DigitalOcean", "TencentCloud", "OVHCloud", "SelfHosted"}
)

// The graph entity types are a schema enum with several hundred values, so they are checked by shape and Wiz does the rest.
var (
	entityTypeRE = regexp.MustCompile(`^[A-Z][A-Z0-9_]{1,63}$`)
	uuidRE       = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	propRE       = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.]{0,63}$`)
	intRE        = regexp.MustCompile(`^-?[0-9]{1,15}$`)
)

// whereOps are the operators of a graph-search property predicate.
var whereOps = []string{"CONTAINS", "EQUALS", "NOT_EQUALS", "STARTS_WITH"}

func fld(name string, def bool, desc string) Field {
	return Field{Name: name, Default: def, Desc: desc}
}

var issueFields = []Field{
	fld("id", true, ""), fld("severity", true, ""), fld("status", true, ""), fld("type", true, ""), fld("createdAt", true, ""),
	fld("updatedAt", false, ""), fld("resolvedAt", false, ""), fld("dueAt", false, ""), fld("statusChangedAt", false, ""),
	fld("description", false, "long text"), fld("url", false, "link to the issue in the Wiz portal"),
	fld("sourceRules.id", false, ""), fld("sourceRules.name", true, "rule or control that raised it"),
	fld("entitySnapshot.id", false, ""), fld("entitySnapshot.name", true, "affected resource"), fld("entitySnapshot.type", false, ""),
	fld("entitySnapshot.nativeType", false, ""), fld("entitySnapshot.cloudPlatform", false, ""), fld("entitySnapshot.region", false, ""),
	fld("entitySnapshot.subscriptionExternalId", false, "cloud account id"), fld("entitySnapshot.subscriptionName", false, ""),
	fld("entitySnapshot.providerId", false, "ARN or resource id"),
	fld("projects.id", false, ""), fld("projects.name", false, ""),
}

func vf(name string, def bool, desc string) Field {
	return Field{Name: name, Frag: "VulnerableAssetBase", Default: def, Desc: desc}
}

var vulnFields = []Field{
	fld("id", true, "finding id"), fld("name", true, "CVE or advisory id"), fld("severity", true, ""), fld("status", true, ""), fld("hasFix", true, ""),
	fld("detailedName", true, "package or component"), fld("version", true, ""), fld("fixedVersion", true, ""),
	vf("vulnerableAsset.name", true, ""), vf("vulnerableAsset.type", true, ""),
	fld("score", false, ""), fld("vendorSeverity", false, ""), fld("epssPercentile", false, ""), fld("hasExploit", false, ""),
	fld("hasCisaKevExploit", false, ""), fld("firstDetectedAt", false, ""), fld("lastDetectedAt", false, ""), fld("resolvedAt", false, ""),
	fld("locationPath", false, ""), fld("portalUrl", false, "link to the finding in the Wiz portal"),
	vf("vulnerableAsset.id", false, ""), vf("vulnerableAsset.cloudPlatform", false, ""), vf("vulnerableAsset.region", false, ""),
	vf("vulnerableAsset.subscriptionExternalId", false, "cloud account id"), vf("vulnerableAsset.subscriptionName", false, ""),
	fld("projects.id", false, ""), fld("projects.name", false, ""),
}

var accountFields = []Field{
	fld("id", true, "Wiz id"), fld("externalId", true, "cloud account id"), fld("name", true, ""), fld("cloudProvider", true, ""),
	fld("linkedProjects.name", true, ""), fld("lastScannedAt", true, ""), fld("firstScannedAt", false, ""),
	fld("resourceCount", false, ""), fld("virtualMachineCount", false, ""), fld("containerCount", false, ""), fld("linkedProjects.id", false, ""),
}

var projectFields = []Field{
	fld("id", true, ""), fld("name", true, ""), fld("slug", true, ""), fld("businessUnit", true, ""), fld("archived", true, ""),
	fld("cloudAccountCount", true, ""), fld("description", false, ""), fld("isFolder", false, ""), fld("parentProject.name", false, ""),
	fld("riskProfile.businessImpact", false, ""), fld("kubernetesClusterCount", false, ""), fld("repositoryCount", false, ""),
	fld("workloadCount", false, ""), fld("entityCount", false, ""), fld("createdAt", false, ""), fld("updatedAt", false, ""),
}

// resourceFields is the catalog of resource and clusters; clusters leaves out type, which is always KUBERNETES_CLUSTER.
func resourceFields(withType bool) []Field {
	return []Field{
		fld("id", true, ""), fld("name", true, ""), fld("type", withType, "graph entity type"), fld("nativeType", true, "provider resource type"),
		fld("cloudPlatform", true, "the cloud: AWS, Azure, GCP"), fld("region", true, ""), fld("status", true, ""),
		fld("cloudAccount.externalId", true, "cloud account id"), fld("cloudAccount.name", false, ""),
		fld("externalId", false, ""), fld("providerUniqueId", false, "ARN or resource id"), fld("projects.name", false, ""),
		fld("createdAt", false, ""), fld("firstSeen", false, ""), fld("lastSeen", false, ""), fld("deletedAt", false, ""),
		fld("isAccessibleFromInternet", false, ""), fld("isOpenToAllInternet", false, ""),
	}
}

var graphFields = []Field{
	fld("id", true, ""), fld("name", true, ""), fld("type", true, ""), fld("providerUniqueId", false, "ARN or resource id"),
	fld("firstSeen", false, ""), fld("lastSeen", false, ""), fld("deletedAt", false, ""), fld("projects.name", false, ""),
	fld("properties", false, "every graph property as one JSON object; large"),
}

var statusFlag = Flag{Name: "status", Type: "csv", Meta: "list", Default: DefaultStatus, Enum: statusWords, Desc: "status filter; any sends none"}

var defs = []*Def{
	{
		Name: "issues", Summary: "list Wiz issues, highest severity first",
		Flags: []Flag{
			{Name: "severity", Type: "csv", Meta: "list", Enum: severities, Desc: "severity filter"},
			statusFlag,
			{Name: "type", Type: "csv", Meta: "list", Enum: issueTypes, Desc: "issue type filter"},
			{Name: "project", Type: "csv", Meta: "ids", Desc: "project ids"},
			{Name: "rule", Type: "csv", Meta: "ids", Desc: "ids of the rule or control that raised the issue"},
		},
		Fields: issueFields, root: "issuesV2",
		decls:   []varDecl{{"filterBy", "IssueFilters"}, {"orderBy", "IssueOrder"}},
		filters: issuesFilters,
	},
	{
		Name: "vulns", Summary: "list vulnerability findings",
		Flags: []Flag{
			{Name: "cve", Type: "csv", Meta: "ids", Desc: "CVE or advisory ids"},
			{Name: "severity", Type: "csv", Meta: "list", Enum: vulnSevs, Desc: "severity filter"},
			{Name: "has-fix", Type: "string", Meta: "bool", Enum: boolWords, Desc: "only findings with, or without, a fix"},
			statusFlag,
			{Name: "project", Type: "csv", Meta: "ids", Desc: "project ids"},
			{Name: "asset", Type: "csv", Meta: "names", Desc: "exact asset names"},
			{Name: "asset-contains", Type: "string", Meta: "text", Desc: "asset name contains text, 2 characters or more"},
		},
		Fields: vulnFields, root: "vulnerabilityFindings",
		decls:   []varDecl{{"filterBy", "VulnerabilityFindingFilters"}},
		filters: vulnsFilters,
	},
	{
		Name: "accounts", Summary: "list connected cloud accounts",
		Flags: []Flag{
			{Name: "cloud", Type: "csv", Meta: "list", Enum: clouds, Desc: "cloud provider filter"},
			{Name: "search", Type: "string", Meta: "text", Desc: "text in the account name or id"},
			{Name: "project", Type: "string", Meta: "id", Desc: "accounts linked to this project id"},
		},
		Fields: accountFields, root: "cloudAccounts",
		decls:   []varDecl{{"filterBy", "CloudAccountFilters"}},
		filters: accountsFilters,
	},
	{
		Name: "projects", Summary: "list projects",
		Flags:  []Flag{{Name: "search", Type: "string", Meta: "text", Desc: "text in the project name"}},
		Fields: projectFields, root: "projects",
		decls:   []varDecl{{"filterBy", "ProjectFilters"}},
		filters: projectsFilters,
	},
	{
		Name: "clusters", Summary: "list Kubernetes clusters",
		Flags: []Flag{
			{Name: "cloud", Type: "csv", Meta: "list", Enum: clouds, Desc: "cloud filter; EKS, AKS and GKE clusters belong to AWS, Azure and GCP"},
			{Name: "search", Type: "string", Meta: "text", Desc: "text in the cluster name"},
		},
		Fields: resourceFields(false), root: "cloudResourcesV2",
		decls:   []varDecl{{"filterBy", "CloudResourceV2Filters"}},
		filters: clustersFilters,
	},
	{
		Name: "resource", Summary: "look up cloud resources by id, type or name",
		Flags: []Flag{
			{Name: "id", Type: "csv", Meta: "uuids", Desc: "Wiz resource ids; each must be a UUID"},
			{Name: "type", Type: "csv", Meta: "types", Desc: "graph entity types, such as VIRTUAL_MACHINE"},
			{Name: "cloud", Type: "csv", Meta: "list", Enum: clouds, Desc: "cloud filter"},
			{Name: "name", Type: "string", Meta: "text", Desc: "name contains text"},
			{Name: "search", Type: "string", Meta: "text", Desc: "free-text search"},
		},
		Fields: resourceFields(true), root: "cloudResourcesV2",
		decls:   []varDecl{{"filterBy", "CloudResourceV2Filters"}},
		filters: resourceFilters,
	},
	{
		Name: "graph-search", Summary: "search the security graph by type and property",
		Flags: []Flag{
			{Name: "type", Type: "csv", Meta: "types", Required: true, Desc: "one graph entity type, such as VIRTUAL_MACHINE"},
			{Name: "where", Type: "repeat", Meta: "prop:OP:value", Desc: "property filter, repeatable; OP is CONTAINS, EQUALS, NOT_EQUALS or STARTS_WITH; true, false and integers are typed, \"quoted\" forces text"},
		},
		Fields: graphFields, root: "graphSearch", wrap: "entities", extra: "maxCountReached",
		decls:   []varDecl{{"query", "GraphEntityQueryInput"}},
		filters: graphFilters,
	},
}

// withFilter returns the variables of a preset: filterBy when a filter is set, plus any fixed ones.
func withFilter(f map[string]any, fixed map[string]any) map[string]any {
	vars := map[string]any{}
	for k, v := range fixed {
		vars[k] = v
	}
	if len(f) > 0 {
		vars["filterBy"] = f
	}
	return vars
}

func eq(v []string) map[string]any { return map[string]any{"equals": v} }

func issuesFilters(a args) (map[string]any, error) {
	flt := map[string]any{}
	sev, err := a.enum("severity", severities)
	if err != nil {
		return nil, err
	}
	set(flt, "severity", sev)
	st, err := a.statuses(statuses)
	if err != nil {
		return nil, err
	}
	set(flt, "status", st)
	ty, err := a.enum("type", issueTypes)
	if err != nil {
		return nil, err
	}
	set(flt, "type", ty)
	pr, err := a.list("project")
	if err != nil {
		return nil, err
	}
	set(flt, "project", pr)
	ru, err := a.list("rule")
	if err != nil {
		return nil, err
	}
	if len(ru) > 0 {
		flt["sourceRule"] = map[string]any{"id": ru}
	}
	return withFilter(flt, map[string]any{"orderBy": map[string]any{"field": "SEVERITY", "direction": "DESC"}}), nil
}

func vulnsFilters(a args) (map[string]any, error) {
	flt := map[string]any{}
	cves, err := a.list("cve")
	if err != nil {
		return nil, err
	}
	for i, c := range cves {
		if len(c) > 4 && strings.EqualFold(c[:4], "CVE-") {
			cves[i] = strings.ToUpper(c)
		}
	}
	if len(cves) > 0 {
		flt["vulnerabilityExternalIdV2"] = eq(cves)
	}
	sev, err := a.enum("severity", vulnSevs)
	if err != nil {
		return nil, err
	}
	set(flt, "severity", sev)
	hf, err := a.enum("has-fix", boolWords)
	if err != nil {
		return nil, err
	}
	if len(hf) > 1 {
		return nil, a.bad("has-fix", "needs one value")
	}
	if len(hf) == 1 {
		flt["hasFix"] = hf[0] == "true"
	}
	st, err := a.statuses(statuses)
	if err != nil {
		return nil, err
	}
	set(flt, "status", st)
	pr, err := a.list("project")
	if err != nil {
		return nil, err
	}
	if len(pr) > 0 {
		flt["projectIdV2"] = eq(pr)
	}
	name := map[string]any{}
	as, err := a.list("asset")
	if err != nil {
		return nil, err
	}
	set(name, "equals", as)
	ct, err := a.one("asset-contains")
	if err != nil {
		return nil, err
	}
	if ct != "" {
		// Measured on the live API: a one-character contains is refused with "value is too short"; two characters are accepted.
		if utf8.RuneCountInString(ct) < 2 {
			return nil, a.bad("asset-contains", "needs 2 characters or more; Wiz refuses a shorter match")
		}
		name["contains"] = []string{ct}
	}
	if len(name) > 0 {
		flt["assetName"] = name
	}
	return withFilter(flt, nil), nil
}

func accountsFilters(a args) (map[string]any, error) {
	flt := map[string]any{}
	cl, err := a.enum("cloud", clouds)
	if err != nil {
		return nil, err
	}
	set(flt, "cloudProvider", cl)
	s, err := a.one("search")
	if err != nil {
		return nil, err
	}
	if s != "" {
		flt["search"] = []string{s} // the account filter takes a list; the other presets take one string
	}
	pr, err := a.one("project")
	if err != nil {
		return nil, err
	}
	set(flt, "projectId", pr)
	return withFilter(flt, nil), nil
}

func projectsFilters(a args) (map[string]any, error) {
	flt := map[string]any{}
	s, err := a.one("search")
	if err != nil {
		return nil, err
	}
	set(flt, "search", s)
	return withFilter(flt, nil), nil
}

func clustersFilters(a args) (map[string]any, error) {
	flt := map[string]any{"type": eq([]string{"KUBERNETES_CLUSTER"})}
	if err := resourceCommon(a, flt); err != nil {
		return nil, err
	}
	return withFilter(flt, nil), nil
}

// resourceCommon adds the cloud and search filters that clusters and resource share.
func resourceCommon(a args, flt map[string]any) error {
	cl, err := a.enum("cloud", clouds)
	if err != nil {
		return err
	}
	if len(cl) > 0 {
		flt["cloudPlatform"] = eq(cl)
	}
	s, err := a.one("search")
	if err != nil {
		return err
	}
	set(flt, "search", s)
	return nil
}

func resourceFilters(a args) (map[string]any, error) {
	flt := map[string]any{}
	ids, err := a.shaped("id", uuidRE, "a UUID such as 1b4e2f5c-0a77-4c2e-9d61-3f0e8a2b7c10", false)
	if err != nil {
		return nil, err
	}
	if len(ids) > 0 {
		flt["id"] = eq(ids)
	}
	ty, err := a.shaped("type", entityTypeRE, "an entity type such as VIRTUAL_MACHINE", true)
	if err != nil {
		return nil, err
	}
	if len(ty) > 0 {
		flt["type"] = eq(ty)
	}
	n, err := a.one("name")
	if err != nil {
		return nil, err
	}
	if n != "" {
		flt["name"] = map[string]any{"contains": []string{n}}
	}
	if err := resourceCommon(a, flt); err != nil {
		return nil, err
	}
	return withFilter(flt, nil), nil
}

func graphFilters(a args) (map[string]any, error) {
	ty, err := a.shaped("type", entityTypeRE, "an entity type such as VIRTUAL_MACHINE", true)
	if err != nil {
		return nil, err
	}
	if len(ty) != 1 {
		return nil, a.bad("type", "takes exactly one entity type; use query for relationships")
	}
	q := map[string]any{"type": ty, "select": true}
	where := map[string]any{}
	for _, w := range a.p["where"] {
		prop, op, val, err := splitWhere(a, w)
		if err != nil {
			return nil, err
		}
		ops, _ := where[prop].(map[string]any)
		if ops == nil {
			ops = map[string]any{}
			where[prop] = ops
		}
		if _, dup := ops[op]; dup {
			return nil, a.bad("where", "property "+prop+" has two "+op+" filters")
		}
		ops[op] = val
	}
	if len(where) > 0 {
		q["where"] = where
	}
	return map[string]any{"query": q}, nil
}

// splitWhere reads prop:OP:value.  The value is everything after the second colon, so it may hold colons.  true, false and
// integers are sent as JSON booleans and numbers, because Wiz does not match the text "true" against a boolean property; a value
// in double quotes is always text.
func splitWhere(a args, w string) (prop, op string, val any, err error) {
	parts := strings.SplitN(w, ":", 3)
	if len(parts) != 3 || parts[2] == "" {
		return "", "", nil, a.bad("where", "expected prop:OP:value, got "+sanitize.String(w, 60))
	}
	prop = parts[0]
	if !propRE.MatchString(prop) {
		return "", "", nil, a.bad("where", "bad property name "+sanitize.String(prop, 40))
	}
	ops, err := a.matchAll("where", []string{parts[1]}, whereOps)
	if err != nil {
		return "", "", nil, err
	}
	raw := parts[2]
	switch {
	case raw == "true":
		val = true
	case raw == "false":
		val = false
	case intRE.MatchString(raw):
		n, _ := strconv.ParseInt(raw, 10, 64)
		val = n
	case len(raw) >= 2 && raw[0] == '"' && raw[len(raw)-1] == '"':
		val = raw[1 : len(raw)-1]
	default:
		val = raw
	}
	return prop, ops[0], val, nil
}
