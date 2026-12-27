package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"

	"github.com/deepyeet/remote-mcp/internal/protocol"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// SEP-2663 tasks adapter (io.modelcontextprotocol/tasks). The
// durable docstore job is the task: taskId is the job_id, creation
// is server-directed (an async document tool call from a client
// that declared the extension for that request returns
// CreateTaskResult instead of the ordinary job-handle result), and
// polling delegates to the same job store as job_status/job_cancel.
// There is no tasks/list and no blocking result method, per SEP.
// Jobs never wait on client input, so input_required is never
// fabricated; tasks/update validates and acknowledges, ignoring
// inputResponses for keys that are not outstanding (none ever are).

const taskPollIntervalMs = 1000

type tasksDeclaredKey struct{}

// withTasksDeclared records whether the client declared the tasks
// extension for this request (per-request _meta capabilities, or
// the initialize handshake for sessionful clients).
func withTasksDeclared(ctx context.Context, declared bool) context.Context {
	return context.WithValue(ctx, tasksDeclaredKey{}, declared)
}

func tasksDeclared(ctx context.Context) bool {
	v, _ := ctx.Value(tasksDeclaredKey{}).(bool)
	return v
}

// clientDeclaredTasks extracts the extension declaration from one
// request. Per-request _meta clientCapabilities win when present
// (SEP-2575 stateless model: a declaration on an earlier request
// does not carry over); otherwise the session's initialize
// capabilities are the negotiation (sessionful clients).
func clientDeclaredTasks(req mcp.Request) bool {
	if req == nil {
		return false
	}
	// A param-less notification (e.g. notifications/initialized
	// with no params member) arrives as a typed-nil params value:
	// the interface is non-nil but GetMeta would dereference nil.
	if params := req.GetParams(); params != nil &&
		!(reflect.ValueOf(params).Kind() == reflect.Pointer && reflect.ValueOf(params).IsNil()) {
		if meta := params.GetMeta(); meta != nil {
			if raw, ok := meta[mcp.MetaKeyClientCapabilities]; ok {
				return capabilitiesDeclareTasks(raw)
			}
		}
	}
	if session, ok := req.GetSession().(*mcp.ServerSession); ok && session != nil {
		if init := session.InitializeParams(); init != nil && init.Capabilities != nil {
			_, declared := init.Capabilities.Extensions[tasksExtensionID]
			return declared
		}
	}
	return false
}

func capabilitiesDeclareTasks(raw any) bool {
	encoded, err := json.Marshal(raw)
	if err != nil {
		return false
	}
	var caps struct {
		Extensions map[string]json.RawMessage `json:"extensions"`
	}
	if err := json.Unmarshal(encoded, &caps); err != nil {
		return false
	}
	settings, declared := caps.Extensions[tasksExtensionID]
	if !declared {
		return false
	}
	// The settings value must be an object (empty means support);
	// a scalar/array declaration is malformed and does not count.
	var obj map[string]any
	return json.Unmarshal(settings, &obj) == nil && obj != nil
}

// missingTasksCapability is the SEP-2663 -32021 error for a client
// that issues tasks/* without declaring the extension.
func missingTasksCapability() error {
	data, _ := json.Marshal(mcp.MissingRequiredClientCapabilityData{
		RequiredCapabilities: &mcp.ClientCapabilities{
			Extensions: map[string]any{tasksExtensionID: map[string]any{}},
		},
	})
	return &jsonrpc.Error{
		Code:    mcp.CodeMissingRequiredClientCapabilities,
		Message: "missing required client capability: " + tasksExtensionID,
		Data:    data,
	}
}

// taskObject is the SEP-2663 Task shape. Status-specific payload
// fields are inlined: result for completed, error is never used
// (tool-level failures are completed with an isError result, per
// SEP; only JSON-RPC execution failures are failed, and the job
// store has no such state to report).
type taskObject struct {
	TaskID         string          `json:"taskId"`
	Status         string          `json:"status"`
	StatusMessage  string          `json:"statusMessage,omitempty"`
	CreatedAt      string          `json:"createdAt,omitempty"`
	LastUpdatedAt  string          `json:"lastUpdatedAt,omitempty"`
	TTLMs          *int64          `json:"ttlMs"`
	PollIntervalMs int64           `json:"pollIntervalMs,omitempty"`
	Result         json.RawMessage `json:"result,omitempty"`
}

// createTaskResult is the polymorphic tools/call result returned
// in lieu of CallToolResult when a task is materialized.
type createTaskResult struct {
	mcp.ResultBase
	ResultType string     `json:"resultType"`
	Task       taskObject `json:"task"`
}

// getTaskResult is the tasks/get result: the detailed task inlined
// with resultType "complete" (the standard result shape for the
// method).
type getTaskResult struct {
	mcp.ResultBase
	ResultType string `json:"resultType"`
	taskObject
}

// ackTaskResult is the empty tasks/update and tasks/cancel result.
type ackTaskResult struct {
	mcp.ResultBase
	ResultType string `json:"resultType"`
}

type taskParams struct {
	mcp.ParamsBase
	TaskID string `json:"taskId"`
}

type updateTaskParams struct {
	mcp.ParamsBase
	TaskID         string                     `json:"taskId"`
	InputResponses map[string]json.RawMessage `json:"inputResponses,omitempty"`
}

// jobToTask maps one durable job to its SEP task shape. Terminal
// completed/failed jobs carry the job_status-shaped payload as the
// CallToolResult the underlying async tool call would eventually
// have produced (failed => isError result, status completed).
func jobToTask(job *JobTask) taskObject {
	task := taskObject{
		TaskID:        job.JobID,
		CreatedAt:     job.CreatedAt,
		LastUpdatedAt: job.UpdatedAt,
		TTLMs:         nil, // job retention is the store TTL policy, not a task TTL
	}
	switch job.State {
	case "queued", "working":
		task.Status = "working"
		task.PollIntervalMs = taskPollIntervalMs
		if job.Stage != "" {
			task.StatusMessage = sanitizeResourceName(job.Stage, "")
		}
	case "completed", "failed":
		task.Status = "completed"
		task.Result = callToolResultJSON(job)
	case "cancelled":
		task.Status = "cancelled"
		if job.Reason != "" {
			task.StatusMessage = sanitizeResourceName(job.Reason, "")
		}
	default:
		// Unknown store state: never invent a terminal verdict.
		task.Status = "working"
		task.PollIntervalMs = taskPollIntervalMs
	}
	return task
}

// callToolResultJSON renders the terminal job payload as a
// CallToolResult JSON object (structuredContent + duplicate text,
// matching Convert). An absent/off-contract payload is replaced
// with a generic validation_failed result rather than emitted.
func callToolResultJSON(job *JobTask) json.RawMessage {
	payload := job.Result
	if _, ok := dataObject(payload); !ok {
		payload = nil
	}
	if payload == nil {
		fallback, _ := json.Marshal(map[string]any{
			"ok": false, "error_code": "validation_failed",
			"error": "job result is unavailable", "next_action": "retry_later",
		})
		encoded, _ := json.Marshal(map[string]any{
			"resultType":        "complete",
			"content":           []map[string]any{{"type": "text", "text": string(fallback)}},
			"structuredContent": json.RawMessage(fallback),
			"isError":           true,
		})
		return encoded
	}
	encoded, err := json.Marshal(map[string]any{
		"resultType":        "complete",
		"content":           []map[string]any{{"type": "text", "text": string(payload)}},
		"structuredContent": payload,
		"isError":           job.IsError,
	})
	if err != nil {
		return nil
	}
	return encoded
}

func registerTasks(server *mcp.Server, opts Options) {
	// Registration errors only occur when shadowing a standard
	// method; tasks/* are extension methods, so a failure here is
	// a programming error and must fail startup like a bad schema.
	must := func(err error) {
		if err != nil {
			panic(err)
		}
	}
	must(mcp.AddReceivingCustomMethod(server, "tasks/get",
		func(ctx context.Context, _ *mcp.ServerSession, params *taskParams) (*getTaskResult, error) {
			principal, err := opts.taskGate(ctx, "tasks/get", taskReadAccess)
			if err != nil {
				return nil, err
			}
			job, err := opts.backendJob(ctx, principal, params.TaskID)
			if err != nil {
				opts.auditExtension("tasks/get", principal, DocumentAccess(ctx), false, errCodeOf(err))
				return nil, err
			}
			opts.auditExtension("tasks/get", principal, DocumentAccess(ctx), true, "")
			return &getTaskResult{ResultType: "complete", taskObject: jobToTask(job)}, nil
		}))
	must(mcp.AddReceivingCustomMethod(server, "tasks/update",
		func(ctx context.Context, _ *mcp.ServerSession, params *updateTaskParams) (*ackTaskResult, error) {
			principal, err := opts.taskGate(ctx, "tasks/update", taskReadAccess)
			if err != nil {
				return nil, err
			}
			// Jobs never request client input, so every
			// inputResponses key is not outstanding and is
			// ignored per SEP; the task must still exist and
			// be visible to the caller.
			if _, err := opts.backendJob(ctx, principal, params.TaskID); err != nil {
				opts.auditExtension("tasks/update", principal, DocumentAccess(ctx), false, errCodeOf(err))
				return nil, err
			}
			opts.auditExtension("tasks/update", principal, DocumentAccess(ctx), true, "")
			return &ackTaskResult{ResultType: "complete"}, nil
		}))
	must(mcp.AddReceivingCustomMethod(server, "tasks/cancel",
		func(ctx context.Context, _ *mcp.ServerSession, params *taskParams) (*ackTaskResult, error) {
			principal, err := opts.taskGate(ctx, "tasks/cancel", taskCancelAccess)
			if err != nil {
				return nil, err
			}
			if !jobIDRe.MatchString(params.TaskID) {
				opts.auditExtension("tasks/cancel", principal, DocumentAccess(ctx), false, "validation_failed")
				return nil, &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "task not found"}
			}
			if _, err := opts.Extensions.CancelJob(ctx, principal, params.TaskID); err != nil {
				rpcErr, code := extensionError(err)
				// Only not-found collapses to the generic task
				// error; disabled/unavailable describe the
				// instance and stay distinguishable.
				if errors.Is(err, ErrExtensionNotFound) {
					rpcErr.Message = "task not found"
				}
				opts.auditExtension("tasks/cancel", principal, DocumentAccess(ctx), false, code)
				return nil, rpcErr
			}
			opts.auditExtension("tasks/cancel", principal, DocumentAccess(ctx), true, "")
			return &ackTaskResult{ResultType: "complete"}, nil
		}))
}

// taskGate enforces, in order: extension capability declaration
// (-32021), then principal + document_access exactly as tools.
func (o Options) taskGate(ctx context.Context, method string, required protocol.DocumentAccess) (string, error) {
	if !o.extensionsEnabled() {
		return "", &jsonrpc.Error{Code: jsonrpc.CodeMethodNotFound, Message: "method not found"}
	}
	if !tasksDeclared(ctx) {
		o.auditExtension(method, Principal(ctx), DocumentAccess(ctx), false, "validation_failed")
		return "", missingTasksCapability()
	}
	return o.extensionGate(ctx, method, required)
}

func errCodeOf(err error) string {
	_, code := extensionError(err)
	return code
}

// backendJob validates the taskId shape and fetches the job,
// mapping every failure to the generic SEP task-not-found error
// (-32602) except disabled/unavailable, which stay distinguishable
// because they describe the instance, not the object.
func (o Options) backendJob(ctx context.Context, principal, taskID string) (*JobTask, error) {
	if !jobIDRe.MatchString(taskID) {
		return nil, &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "task not found"}
	}
	job, err := o.Extensions.GetJob(ctx, principal, taskID)
	if err != nil {
		rpcErr, _ := extensionError(err)
		if errors.Is(err, ErrExtensionNotFound) {
			rpcErr.Message = "task not found"
		}
		return nil, rpcErr
	}
	if job == nil || job.JobID != taskID {
		return nil, &jsonrpc.Error{Code: jsonrpc.CodeInternalError, Message: "internal error"}
	}
	return job, nil
}

// asyncDocumentTools are the durable-job tools whose queued/working
// handle may materialize as a task. This mirrors the docpack async
// set; mcpserver cannot import docpack, and the conversion below
// additionally requires a queued/working job handle in the result,
// so a stale entry here could only ever convert a real job handle.
var asyncDocumentTools = map[string]bool{
	"scan_process": true, "image_process": true, "image_stitch": true,
	"document_ocr": true, "document_transform": true, "form_fill": true,
	"document_redact": true, "document_sanitize": true,
	"document_pipeline": true, "corpus_ingest": true,
}

// maybeCreateTask converts one async tool call result into a
// CreateTaskResult when every condition holds: extensions enabled
// on this surface, the client declared the extension for this
// request, the caller has full document access (async tools are
// full), the call was not an _ack projection, and the result is a
// non-error queued/working job handle. Otherwise it returns nil
// and the ordinary result crosses unchanged — tools stay 100%
// usable without tasks, and a terminal idempotent replay keeps
// its ordinary final result.
func (o Options) maybeCreateTask(ctx context.Context, toolName string, ack bool, result mcp.Result) mcp.Result {
	if !o.extensionsEnabled() || ack || !tasksDeclared(ctx) || !asyncDocumentTools[toolName] {
		return nil
	}
	if !DocumentAccess(ctx).Allows(protocol.AccessFull) || Principal(ctx) == "" {
		return nil
	}
	callResult, ok := result.(*mcp.CallToolResult)
	if !ok || callResult == nil || callResult.IsError {
		return nil
	}
	raw, err := json.Marshal(callResult.StructuredContent)
	if err != nil {
		return nil
	}
	var handle struct {
		JobID string `json:"job_id"`
		State string `json:"state"`
		Stage string `json:"stage"`
	}
	if err := json.Unmarshal(raw, &handle); err != nil {
		return nil
	}
	if !jobIDRe.MatchString(handle.JobID) ||
		(handle.State != "queued" && handle.State != "working") {
		return nil
	}
	o.auditExtension("tasks/create", Principal(ctx), DocumentAccess(ctx), true, "")
	return &createTaskResult{
		ResultType: "task",
		Task: jobToTask(&JobTask{
			JobID: handle.JobID, State: handle.State, Stage: handle.Stage,
		}),
	}
}
