package redu

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
)

// Templates built from container images (POST /v1/sandboxes/templates/builds and the routes after it). They need the
// API version of 27 Nov 2026; an API from before answers them 404 not_found.

// Format prints the credentials with the password as [redacted], whatever the verb, so that a log of the input never
// holds it.
func (r RegistryAuth) Format(f fmt.State, verb rune) {
	if verb == 'v' && f.Flag('#') {
		fmt.Fprintf(f, "redu.RegistryAuth{Username:%q, Password:\"[redacted]\"}", r.Username)
		return
	}
	fmt.Fprintf(f, "{Username:%s Password:[redacted]}", r.Username)
}

// String is the credentials with the password as [redacted].
func (r RegistryAuth) String() string { return fmt.Sprint(r) }

// decodeBuild reads a build: its id, image and status (a sandbox and a snapshot have no image).
func decodeBuild(a *answer) (*TemplateBuild, bool) {
	m := object(a.body)
	if m == nil || !hasString(m, "id") || !hasString(m, "image") || !hasString(m, "status") {
		return nil, false
	}
	var b TemplateBuild
	if json.Unmarshal(a.body, &b) != nil {
		return nil, false
	}
	return &b, true
}

// BuildTemplate sends POST /v1/sandboxes/templates/builds: a private template of your account, built from a container
// image. It returns the build (Status TemplateBuildQueued) once redu has accepted it; it then goes on by itself
// (pulling, unpacking, building, uploading, registering) to TemplateBuildDone, with its TemplateID, or
// TemplateBuildFailed, with its Error: GetTemplateBuild reads it with its log. A 202 is waited on through
// GET /v1/sandboxes/requests/sandbox-template-build-{uuid}; StartBuildTemplate does not wait. Once it is done,
// Create with Template: *build.TemplateID makes sandboxes from it.
//
// A built template is billed as stored data, as a snapshot is, from when its build is done until DeleteTemplate
// deletes it; the build itself costs nothing. in.RegistryAuth is sent once, for this build, and never put in an error
// by this client. One build runs at a time per account (409 template_build_in_progress), so a repeat never starts
// two; the client never repeats it by itself, and sends no Idempotency-Key. 409 template_name_taken,
// template_limit_reached, template_builds_unavailable; 429 template_build_rate_limited (never sent again by the
// client); 400 template_build_refused; 402 spend_cap_reached.
func (s *SandboxService) BuildTemplate(ctx context.Context, in TemplateBuildInput, opts *WaitOptions) (*TemplateBuild, error) {
	b, p, err := s.StartBuildTemplate(ctx, in)
	if err != nil || b != nil {
		return b, err
	}
	st, err := s.WaitForRequest(ctx, p.WorkflowID, opts.timeout())
	if err != nil {
		return nil, err
	}
	if st.Build == nil {
		return nil, &Error{Status: http.StatusCreated, Code: CodeUnexpectedAnswer, Method: http.MethodGet, WorkflowID: p.WorkflowID,
			Message: "redu ended the template build's start without the build."}
	}
	return st.Build, nil
}

// StartBuildTemplate sends POST /v1/sandboxes/templates/builds and does not wait: the build (201), or the 202's
// PendingRequest, whose WorkflowID (sandbox-template-build-{uuid}) is read with GetRequest or WaitForRequest.
func (s *SandboxService) StartBuildTemplate(ctx context.Context, in TemplateBuildInput) (*TemplateBuild, *PendingRequest, error) {
	if in.Name == "" || in.Image == "" {
		return nil, nil, errors.New("redu: BuildTemplate needs a Name and an Image")
	}
	if in.RegistryAuth != nil && (in.RegistryAuth.Username == "" || in.RegistryAuth.Password == "") {
		return nil, nil, errors.New("redu: RegistryAuth needs both a Username and a Password")
	}
	const path = "/v1/sandboxes/templates/builds"
	a, err := s.t.request(ctx, http.MethodPost, path, in, nil)
	if err != nil {
		return nil, nil, err
	}
	if a.status == http.StatusCreated {
		if b, ok := decodeBuild(a); ok {
			return b, nil, nil
		}
	}
	if p := pendingOf(a); p != nil {
		if RequestKindOf(p.WorkflowID) != RequestTemplateBuild {
			return nil, nil, notThisCall(a, http.MethodPost, path, "the template build", "the workflow id of another kind of request ("+p.WorkflowID+")")
		}
		return nil, p, nil
	}
	return nil, nil, unexpected(a, http.MethodPost, path, "the template build")
}

// ListTemplateBuilds reads GET /v1/sandboxes/templates/builds: your template builds, newest first, as redu last
// recorded them.
func (s *SandboxService) ListTemplateBuilds(ctx context.Context) ([]TemplateBuild, error) {
	const path = "/v1/sandboxes/templates/builds"
	a, err := s.read(ctx, path, "the template builds")
	if err != nil {
		return nil, err
	}
	var out struct {
		Builds []TemplateBuild `json:"builds"`
	}
	if a.status != http.StatusOK || object(a.body) == nil || json.Unmarshal(a.body, &out) != nil || out.Builds == nil {
		return nil, unexpected(a, http.MethodGet, path, "the template builds")
	}
	return out.Builds, nil
}

func buildPath(buildID string) (string, error) {
	p, err := seg(buildID, "buildID")
	if err != nil {
		return "", err
	}
	return "/v1/sandboxes/templates/builds/" + p, nil
}

// GetTemplateBuild reads GET /v1/sandboxes/templates/builds/{build_id}: one build as it is now, with its Log. A read:
// a 202 or a lost answer is read again. 404 template_build_not_found.
func (s *SandboxService) GetTemplateBuild(ctx context.Context, buildID string) (*TemplateBuild, error) {
	path, err := buildPath(buildID)
	if err != nil {
		return nil, err
	}
	a, err := s.read(ctx, path, "the template build")
	if err != nil {
		return nil, err
	}
	b, ok := decodeBuild(a)
	if a.status != http.StatusOK || !ok {
		return nil, unexpected(a, http.MethodGet, path, "the template build")
	}
	return b, nil
}

// CancelTemplateBuild sends DELETE /v1/sandboxes/templates/builds/{build_id}: a build still running is cancelled
// (TemplateBuildCancelling: it stops at its next step, cleans up and then reads failed; cancel it again to forget
// it), one that is registering its template can no longer be stopped (TemplateBuildFinishing), and one that ended is
// forgotten (TemplateBuildForgotten: no longer listed; the template it made stays, billed until DeleteTemplate deletes
// it). TemplateBuildCancelPending: redu had no answer within its wait, so cancel it again in a moment
// (ListTemplateBuilds shows the build until it is forgotten); its WorkflowID is not read at /v1/sandboxes/requests.
// 404 template_build_not_found.
func (s *SandboxService) CancelTemplateBuild(ctx context.Context, buildID string) (*TemplateBuildCancel, error) {
	path, err := buildPath(buildID)
	if err != nil {
		return nil, err
	}
	a, err := s.t.request(ctx, http.MethodDelete, path, nil, nil)
	if err != nil {
		return nil, err
	}
	if a.status == http.StatusNoContent {
		return &TemplateBuildCancel{ID: buildID, Status: TemplateBuildForgotten}, nil
	}
	if p := pendingOf(a); p != nil {
		return &TemplateBuildCancel{ID: buildID, Status: TemplateBuildCancelPending, Message: p.Message, WorkflowID: p.WorkflowID}, nil
	}
	if a.status == http.StatusAccepted {
		var c TemplateBuildCancel
		if json.Unmarshal(a.body, &c) == nil && (c.Status == TemplateBuildCancelling || c.Status == TemplateBuildFinishing) {
			if c.ID == "" {
				c.ID = buildID
			}
			return &c, nil
		}
	}
	return nil, unexpected(a, http.MethodDelete, path, "the template build's cancel")
}

// DeleteTemplate sends DELETE /v1/sandboxes/templates/{template_id}: one of your built templates deleted, and its
// storage charge ended. Sandboxes made from it keep running. It returns once it is gone (204); a 202 is waited on
// through GET /v1/sandboxes/requests/sandbox-template-delete-{template_id}-{uuid}; StartDeleteTemplate does not wait.
// 404 template_not_found for a template your account did not build; 409 template_in_use while snapshots need it
// (TemplateInUseSnapshots names them: delete those first).
func (s *SandboxService) DeleteTemplate(ctx context.Context, templateID string, opts *WaitOptions) error {
	p, err := s.StartDeleteTemplate(ctx, templateID)
	if err != nil || p == nil {
		return err
	}
	_, err = s.WaitForRequest(ctx, p.WorkflowID, opts.timeout())
	return err
}

// StartDeleteTemplate sends DELETE /v1/sandboxes/templates/{template_id} and does not wait: nil once the template is
// gone (204), or the 202's PendingRequest.
func (s *SandboxService) StartDeleteTemplate(ctx context.Context, templateID string) (*PendingRequest, error) {
	p, err := seg(templateID, "templateID")
	if err != nil {
		return nil, err
	}
	// No body: the route takes none.
	return s.noContent(ctx, http.MethodDelete, "/v1/sandboxes/templates/"+p, "the template's delete")
}

// TemplateInUseSnapshots is the snapshots a template's delete was refused for (409 template_in_use, at once or at
// its request's end): each one's id and name. nil when the error names none.
func TemplateInUseSnapshots(err error) []SnapshotRef {
	e, ok := AsError(err)
	if !ok || len(e.Details) == 0 {
		return nil
	}
	var d struct {
		Snapshots []SnapshotRef `json:"snapshots"`
	}
	if json.Unmarshal(e.Details, &d) != nil {
		return nil
	}
	return d.Snapshots
}
