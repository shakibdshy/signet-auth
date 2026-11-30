package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/shakibdshy/signet-auth/internal/core"
)

var timeType = reflect.TypeOf(time.Time{})

var namedTypes = map[string]reflect.Type{
	"TokenPair":                     reflect.TypeOf(core.TokenPair{}),
	"OAuthStartResult":              reflect.TypeOf(core.OAuthStartResult{}),
	"ListAPIKeysResult":             reflect.TypeOf(core.ListAPIKeysResult{}),
	"CreateAPIKeyResult":            reflect.TypeOf(core.CreateAPIKeyResult{}),
	"Principal":                     reflect.TypeOf(core.Principal{}),
	"ListOrganizationsResult":       reflect.TypeOf(core.ListOrganizationsResult{}),
	"CreateOrganizationResult":      reflect.TypeOf(core.CreateOrganizationResult{}),
	"ListOrganizationMembersResult": reflect.TypeOf(core.ListOrganizationMembersResult{}),
	"AdminListUsersResult":          reflect.TypeOf(core.AdminListUsersResult{}),
	"ListSessionsResult":            reflect.TypeOf(core.ListSessionsResult{}),
	"ImpersonationResult":           reflect.TypeOf(core.ImpersonationResult{}),
	"PasskeyCeremonyResult":         reflect.TypeOf(core.PasskeyCeremonyResult{}),
	"PasskeyListResult":             reflect.TypeOf(core.PasskeyListResult{}),
	"SignInResult":                  reflect.TypeOf(core.SignInResult{}),
	"SignUpResult":                  reflect.TypeOf(core.SignUpResult{}),
	"SessionUser":                   reflect.TypeOf(core.SessionUser{}),
	"UserInfo":                      reflect.TypeOf(core.UserInfo{}),
	"VerifyEmailAndSignInResult":    reflect.TypeOf(core.VerifyEmailAndSignInResult{}),
	"OAuthAuthorizeResult":          reflect.TypeOf(core.OAuthAuthorizeResult{}),
	"OAuthTokenResult":              reflect.TypeOf(core.OAuthTokenResult{}),
	"DeviceAuthorizeResult":         reflect.TypeOf(core.DeviceAuthorizeResult{}),
	"SSOStartResult":                reflect.TypeOf(core.SSOStartResult{}),
	"SSOCallbackResult":             reflect.TypeOf(core.SSOCallbackResult{}),
	"SSOConnectionInfo":             reflect.TypeOf(core.SSOConnectionInfo{}),
	"SAMLStartResult":               reflect.TypeOf(core.SAMLStartResult{}),
	"SAMLACSResult":                 reflect.TypeOf(core.SAMLACSResult{}),
}

type oasDocument struct {
	OpenAPI    string                      `json:"openapi"`
	Info       oasInfo                     `json:"info"`
	Paths      map[string]map[string]oasOp `json:"paths"`
	Components oasComponents               `json:"components"`
}

type oasInfo struct {
	Title   string `json:"title"`
	Version string `json:"version"`
}

type oasComponents struct {
	Schemas         map[string]any `json:"schemas"`
	SecuritySchemes map[string]any `json:"securitySchemes,omitempty"`
}

type oasOp struct {
	OperationID string                 `json:"operationId"`
	Summary     string                 `json:"summary"`
	Description string                 `json:"description,omitempty"`
	Parameters  []oasParameter         `json:"parameters,omitempty"`
	Security    []map[string][]string  `json:"security,omitempty"`
	RequestBody *oasRequestBody        `json:"requestBody,omitempty"`
	Responses   map[string]oasResponse `json:"responses"`
}

type oasParameter struct {
	Name     string `json:"name"`
	In       string `json:"in"`
	Required bool   `json:"required"`
	Schema   any    `json:"schema"`
}

type oasRequestBody struct {
	Required bool                `json:"required"`
	Content  map[string]oasMedia `json:"content"`
}

type oasMedia struct {
	Schema any `json:"schema"`
}

type oasResponse struct {
	Description string              `json:"description"`
	Content     map[string]oasMedia `json:"content,omitempty"`
}

type generator struct {
	components     map[string]any
	inProgress     map[string]bool
	optionalFields map[string][]string
}

func (g *generator) objectSchema(t reflect.Type, optional []string) any {
	properties := make(map[string]any)
	required := []string{}
	for i := 0; i < t.NumField(); i++ {
		field := t.Field(i)
		tag := field.Tag.Get("json")
		if tag == "-" {
			continue
		}
		name := strings.Split(tag, ",")[0]
		if name == "" {
			name = field.Name
		}
		properties[name] = g.schemaFor(field.Type)
		skip := strings.Contains(tag, "omitempty")
		for _, extra := range optional {
			if extra == name {
				skip = true
				break
			}
		}
		if !skip {
			required = append(required, name)
		}
	}
	schema := map[string]any{"type": "object", "properties": properties}
	if len(required) > 0 {
		schema["required"] = required
	}
	return schema
}

func (g *generator) schemaFor(t reflect.Type) any {
	if t.Kind() == reflect.Pointer {
		underlying := g.schemaFor(t.Elem())
		if m, ok := underlying.(map[string]any); ok {
			m["nullable"] = true
			return m
		}
		return map[string]any{"allOf": []any{underlying}, "nullable": true}
	}
	if t == timeType {
		return map[string]any{"type": "string", "format": "date-time"}
	}
	switch t.Kind() {
	case reflect.String:
		return map[string]any{"type": "string"}
	case reflect.Bool:
		return map[string]any{"type": "boolean"}
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return map[string]any{"type": "integer"}
	case reflect.Float32, reflect.Float64:
		return map[string]any{"type": "number"}
	case reflect.Slice, reflect.Array:
		return map[string]any{"type": "array", "items": g.schemaFor(t.Elem())}
	case reflect.Map:
		return map[string]any{"type": "object", "additionalProperties": g.schemaFor(t.Elem())}
	case reflect.Struct:
		name := t.Name()
		if name == "" {
			return g.objectSchema(t, nil)
		}
		if _, ok := g.components[name]; !ok && !g.inProgress[name] {
			g.inProgress[name] = true
			g.components[name] = g.objectSchema(t, g.optionalFields[name])
			delete(g.inProgress, name)
		}
		return map[string]any{"$ref": "#/components/schemas/" + name}
	default:
		return map[string]any{"type": "object"}
	}
}

func (g *generator) responseSchema(spec ResponseSpec) (any, error) {
	if spec.Ref != "" {
		t, ok := namedTypes[spec.Ref]
		if !ok {
			return nil, fmt.Errorf("unknown response ref: %s", spec.Ref)
		}
		return g.schemaFor(t), nil
	}
	if len(spec.Fields) == 0 {
		return nil, nil
	}
	properties := make(map[string]any, len(spec.Fields))
	required := make([]string, 0, len(spec.Fields))
	optional := make(map[string]bool, len(spec.Optional))
	for _, name := range spec.Optional {
		optional[name] = true
	}
	for _, field := range spec.Fields {
		if field.Schema.Type != nil {
			properties[field.Name] = g.schemaFor(field.Schema.Type)
		} else if field.Schema.Ref != "" {
			t, ok := namedTypes[field.Schema.Ref]
			if !ok {
				return nil, fmt.Errorf("unknown field ref: %s", field.Schema.Ref)
			}
			properties[field.Name] = g.schemaFor(t)
		}
		if !optional[field.Name] {
			required = append(required, field.Name)
		}
	}
	return map[string]any{"type": "object", "properties": properties, "required": required}, nil
}

// Generate produces an OpenAPI 3.1 document describing the contract.
func Generate(contract Contract) ([]byte, error) {
	g := &generator{
		components: make(map[string]any), inProgress: make(map[string]bool), optionalFields: contract.OptionalFields,
	}

	codes := make(map[string]bool)
	codes["invalid_input"] = true
	codes["internal_error"] = true
	for _, spec := range contract.Errors {
		codes[spec.Code] = true
	}
	codeList := make([]string, 0, len(codes))
	for code := range codes {
		codeList = append(codeList, code)
	}
	sort.Strings(codeList)
	g.components["ApiError"] = map[string]any{
		"type":     "object",
		"required": []string{"error", "message"},
		"properties": map[string]any{
			"error":   map[string]any{"type": "string", "enum": codeList},
			"message": map[string]any{"type": "string"},
		},
	}

	doc := oasDocument{
		OpenAPI: "3.1.0",
		Info:    oasInfo{Title: "Signet HTTP API", Version: "1.0.0-beta.4"},
		Paths:   make(map[string]map[string]oasOp),
	}

	for _, endpoint := range contract.Endpoints {
		operations := make(map[string]oasOp)
		for _, method := range endpoint.Methods {
			op := oasOp{
				OperationID: endpoint.Name + "_" + strings.ToLower(method.Verb),
				// The HTTP method is already shown as a colour-coded badge in
				// the reference UI. Multi-method routes need a short label so
				// their pages do not share an identical title.
				Summary:   operationSummary(endpoint.Name, method.Verb, len(endpoint.Methods) > 1),
				Responses: make(map[string]oasResponse),
			}
			if method.Request != nil {
				op.RequestBody = &oasRequestBody{
					Required: true,
					Content: map[string]oasMedia{
						"application/json": {Schema: g.schemaFor(method.Request)},
					},
				}
			}
			for _, parameter := range method.Parameters {
				op.Parameters = append(op.Parameters, oasParameter{
					Name: parameter.Name, In: parameter.In, Required: parameter.Required,
					Schema: map[string]any{"type": parameter.Type},
				})
			}
			if endpoint.Auth {
				op.Security = []map[string][]string{{"sessionCookie": {}}}
			}
			if !endpoint.Anonymous && (method.Verb == "POST" || method.Verb == "PUT" || method.Verb == "PATCH" || method.Verb == "DELETE") {
				op.Parameters = append(op.Parameters, oasParameter{
					Name: "X-CSRF-Token", In: "header", Required: false,
					Schema: map[string]any{"type": "string"},
				})
			}
			success := oasResponse{Description: "Success"}
			schema, err := g.responseSchema(method.Response)
			if err != nil {
				return nil, err
			}
			if schema != nil {
				success.Content = map[string]oasMedia{"application/json": {Schema: schema}}
			}
			op.Responses[strconv.Itoa(method.Status)] = success
			// A status can carry several error codes, so describe the status
			// itself rather than picking one code that mislabels other endpoints.
			statuses := make(map[string]bool)
			for _, spec := range contract.Errors {
				statuses[strconv.Itoa(spec.Status)] = true
			}
			for status := range statuses {
				if _, exists := op.Responses[status]; exists {
					continue
				}
				op.Responses[status] = oasResponse{
					Description: statusText(status),
					Content: map[string]oasMedia{
						"application/json": {Schema: map[string]any{"$ref": "#/components/schemas/ApiError"}},
					},
				}
			}
			operations[strings.ToLower(method.Verb)] = op
		}
		doc.Paths["/"+endpoint.Name] = operations
	}
	for path, operations := range scimPaths() {
		doc.Paths[path] = operations
	}
	g.scimComponents()
	doc.Components.Schemas = g.components
	doc.Components.SecuritySchemes = map[string]any{
		"sessionCookie": map[string]any{
			"type": "apiKey", "in": "cookie", "name": "signet_session",
		},
		"csrfToken": map[string]any{
			"type": "apiKey", "in": "header", "name": "X-CSRF-Token",
		},
		"scimBearer": map[string]any{
			"type": "http", "scheme": "bearer",
			"description": "SCIM provisioning bearer token — Authorization: Bearer <Config.SCIM.Token>",
		},
	}

	return json.MarshalIndent(doc, "", "  ")
}

// scimPaths describes the opt-in SCIM 2.0 provisioning surface served under
// {prefix}/scim. These routes bypass the reflective contract — they are a
// bearer-token protocol server, not session-cookie endpoints — so they are
// specified statically, mirroring what internal/scim serves: full CRUD plus
// PATCH on /Users and /Groups, RFC 7644 paging, and no filter support. The
// discovery endpoints (/Schemas, /ResourceTypes, /ServiceProviderConfig) are
// deliberately disabled and answer 404.
func scimPaths() map[string]map[string]oasOp {
	bearer := []map[string][]string{{"scimBearer": {}}}
	idParam := oasParameter{Name: "id", In: "path", Required: true, Schema: map[string]any{"type": "string"}}
	pageParams := []oasParameter{
		{Name: "startIndex", In: "query", Required: false, Schema: map[string]any{"type": "integer"}},
		{Name: "count", In: "query", Required: false, Schema: map[string]any{"type": "integer",
			"description": "Page size; the server caps results at 100 per page"}},
	}
	list := map[string]oasResponse{
		"200": {Description: "Success", Content: map[string]oasMedia{
			"application/scim+json": {Schema: scimRef("ScimListResponse")}},
		},
		"401": scimUnauthorized(),
		"404": scimNotFound(),
	}
	item := func(schema string) map[string]oasResponse {
		return map[string]oasResponse{
			"200": {Description: "Success", Content: map[string]oasMedia{
				"application/scim+json": {Schema: scimRef(schema)}},
			},
			"401": scimUnauthorized(),
			"404": scimNotFound(),
		}
	}
	create := func(schema string) map[string]oasResponse {
		return map[string]oasResponse{
			"201": {Description: "Created", Content: map[string]oasMedia{
				"application/scim+json": {Schema: scimRef(schema)}},
			},
			"401": scimUnauthorized(),
			"404": scimNotFound(),
		}
	}
	remove := map[string]oasResponse{
		"204": {Description: "Deleted"},
		"401": scimUnauthorized(),
		"404": scimNotFound(),
	}
	body := func(schema string) *oasRequestBody {
		return &oasRequestBody{Required: true, Content: map[string]oasMedia{
			"application/scim+json": {Schema: scimRef(schema)}},
		}
	}
	patchBody := func() *oasRequestBody { return body("ScimPatchRequest") }
	op := func(id, summary, description string, responses map[string]oasResponse, req *oasRequestBody, params ...oasParameter) oasOp {
		return oasOp{
			OperationID: id, Summary: summary, Description: description,
			Parameters: params, Security: bearer, RequestBody: req, Responses: responses,
		}
	}
	authNote := "Bearer-token authenticated. Served only when Config.SCIM is configured; when it is not, every SCIM request answers 401. Requests and responses use application/scim+json."
	return map[string]map[string]oasOp{
		"/scim/Users": {
			"get": op("scimUsers_list", "/scim/Users · list",
				"List provisioned Users. Filtering is not supported; paging uses startIndex and count.",
				list, nil, pageParams...),
			"post": op("scimUsers_create", "/scim/Users · create",
				"Provision a User: creates the account with a verified email. "+
					"The email arrives from emails[0].value or userName.", create("ScimUser"), body("ScimUserInput")),
		},
		"/scim/Users/{id}": {
			"get": op("scimUsers_get", "/scim/Users/{id}", authNote, item("ScimUser"), nil, idParam),
			"put": op("scimUsers_replace", "/scim/Users/{id} · replace", authNote, item("ScimUser"), body("ScimUserInput"), idParam),
			"patch": op("scimUsers_patch", "/scim/Users/{id} · patch",
				"Patch a User. Signet applies replace operations on the active attribute (deactivate = ban).",
				item("ScimUser"), patchBody(), idParam),
			"delete": op("scimUsers_delete", "/scim/Users/{id} · delete", authNote, remove, nil, idParam),
		},
		"/scim/Groups": {
			"get":  op("scimGroups_list", "/scim/Groups · list", "List directory Groups.", list, nil, pageParams...),
			"post": op("scimGroups_create", "/scim/Groups · create", "Create a Group.", create("ScimGroup"), body("ScimGroupInput")),
		},
		"/scim/Groups/{id}": {
			"get": op("scimGroups_get", "/scim/Groups/{id}", authNote, item("ScimGroup"), nil, idParam),
			"put": op("scimGroups_replace", "/scim/Groups/{id} · replace", authNote, item("ScimGroup"), body("ScimGroupInput"), idParam),
			"patch": op("scimGroups_patch", "/scim/Groups/{id} · patch",
				"Patch a Group. Signet applies replace operations on the members attribute; "+
					"Group membership projects onto User roles.", item("ScimGroup"), patchBody(), idParam),
			"delete": op("scimGroups_delete", "/scim/Groups/{id} · delete", authNote, remove, nil, idParam),
		},
	}
}

// scimComponents adds the SCIM resource schemas. They describe what Signet
// serves and consumes on the User and Group projections — not the full RFC
// 7643 core schemas, which the SCIM server tolerates extra attributes on.
func (g *generator) scimComponents() {
	g.components["ScimMeta"] = map[string]any{
		"type": "object",
		"properties": map[string]any{
			"resourceType": map[string]any{"type": "string"},
			"created":      map[string]any{"type": "string", "format": "date-time"},
			"lastModified": map[string]any{"type": "string", "format": "date-time"},
			"location":     map[string]any{"type": "string"},
		},
	}
	g.components["ScimUser"] = map[string]any{
		"type":     "object",
		"required": []string{"schemas", "id", "userName", "active"},
		"properties": map[string]any{
			"schemas":    scimSchemas(),
			"id":         map[string]any{"type": "string"},
			"externalId": map[string]any{"type": "string", "description": "The directory's identifier for this User"},
			"userName":   map[string]any{"type": "string", "description": "The provisioned User's email"},
			"active":     map[string]any{"type": "boolean", "description": "false once the User is banned"},
			"emails": map[string]any{"type": "array", "items": map[string]any{
				"type": "object", "required": []string{"value"},
				"properties": map[string]any{
					"value":   map[string]any{"type": "string"},
					"primary": map[string]any{"type": "boolean"},
				},
			}},
			"meta": scimRef("ScimMeta"),
		},
	}
	g.components["ScimGroup"] = map[string]any{
		"type":     "object",
		"required": []string{"schemas", "id", "displayName"},
		"properties": map[string]any{
			"schemas":     scimSchemas(),
			"id":          map[string]any{"type": "string"},
			"externalId":  map[string]any{"type": "string", "description": "The directory's identifier for this Group"},
			"displayName": map[string]any{"type": "string"},
			"members": map[string]any{"type": "array", "description": "Member User references; membership projects onto roles",
				"items": map[string]any{
					"type": "object", "required": []string{"value"},
					"properties": map[string]any{"value": map[string]any{"type": "string"}},
				},
			},
			"meta": scimRef("ScimMeta"),
		},
	}
	g.components["ScimUserInput"] = map[string]any{
		"type":     "object",
		"required": []string{"userName"},
		"properties": map[string]any{
			"userName":   map[string]any{"type": "string", "description": "The User's email"},
			"externalId": map[string]any{"type": "string"},
			"active":     map[string]any{"type": "boolean", "description": "false provisions the User banned"},
			"emails": map[string]any{"type": "array", "items": map[string]any{
				"type": "object", "required": []string{"value"},
				"properties": map[string]any{
					"value":   map[string]any{"type": "string"},
					"primary": map[string]any{"type": "boolean"},
				},
			}},
		},
	}
	g.components["ScimGroupInput"] = map[string]any{
		"type":     "object",
		"required": []string{"displayName"},
		"properties": map[string]any{
			"displayName": map[string]any{"type": "string"},
			"externalId":  map[string]any{"type": "string"},
			"members": map[string]any{"type": "array", "items": map[string]any{
				"type": "object", "required": []string{"value"},
				"properties": map[string]any{"value": map[string]any{"type": "string"}},
			}},
		},
	}
	g.components["ScimPatchRequest"] = map[string]any{
		"type":     "object",
		"required": []string{"Operations"},
		"properties": map[string]any{
			"schemas": scimSchemas(),
			"Operations": map[string]any{"type": "array", "items": map[string]any{
				"type": "object", "required": []string{"op"},
				"properties": map[string]any{
					"op":    map[string]any{"type": "string", "enum": []string{"add", "replace", "remove"}},
					"path":  map[string]any{"type": "string"},
					"value": map[string]any{"description": "The new value; shape depends on op and path"},
				},
			}},
		},
	}
	g.components["ScimListResponse"] = map[string]any{
		"type":     "object",
		"required": []string{"totalResults", "startIndex", "itemsPerPage", "Resources"},
		"properties": map[string]any{
			"schemas":      scimSchemas(),
			"totalResults": map[string]any{"type": "integer"},
			"startIndex":   map[string]any{"type": "integer"},
			"itemsPerPage": map[string]any{"type": "integer"},
			"Resources": map[string]any{"type": "array", "items": map[string]any{
				"oneOf": []any{scimRef("ScimUser"), scimRef("ScimGroup")},
			}},
		},
	}
	g.components["ScimError"] = map[string]any{
		"type":     "object",
		"required": []string{"detail", "status"},
		"properties": map[string]any{
			"schemas": scimSchemas(),
			"detail":  map[string]any{"type": "string"},
			"status":  map[string]any{"type": "string"},
		},
	}
}

func scimSchemas() map[string]any {
	return map[string]any{"type": "array", "items": map[string]any{"type": "string"},
		"description": "SCIM schema URIs of this resource"}
}

func scimRef(schema string) map[string]any {
	return map[string]any{"$ref": "#/components/schemas/" + schema}
}

func scimUnauthorized() oasResponse {
	return oasResponse{Description: "Missing or invalid bearer token, or SCIM not configured"}
}

func scimNotFound() oasResponse {
	return oasResponse{Description: "Resource not found", Content: map[string]oasMedia{
		"application/scim+json": {Schema: scimRef("ScimError")}},
	}
}

func statusText(status string) string {
	n, err := strconv.Atoi(status)
	if err != nil {
		return status
	}
	return http.StatusText(n)
}

// operationSummary returns the reference title for an operation. Multi-method
// routes get a human-readable suffix; the HTTP verb stays in the method badge.
func operationSummary(name, verb string, shared bool) string {
	if !shared {
		return "/" + name
	}
	labels := map[string]string{
		"api-keys|GET": "list", "api-keys|POST": "create",
		"organizations|GET": "list", "organizations|POST": "create",
		"sessions|GET": "list", "sessions|DELETE": "revoke all",
	}
	if label, ok := labels[name+"|"+verb]; ok {
		return "/" + name + " · " + label
	}
	return "/" + name
}
