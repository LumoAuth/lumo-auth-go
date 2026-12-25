package lumoauth

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"testing"
)

// A task can be one step of an open task: the request names the parent in
// parent_task_id, and the answer's parent_task_id is exposed.
func TestJitParentTask(t *testing.T) {
	var bodies []map[string]any
	handler := func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/orgs/acme-corp/api/v1/jit/task" {
			raw, _ := io.ReadAll(r.Body)
			var body map[string]any
			_ = json.Unmarshal(raw, &body)
			bodies = append(bodies, body)
			answer := map[string]any{"task_id": "task_child", "caep_session_id": "caep_1"}
			if parent, ok := body["parent_task_id"]; ok {
				answer["parent_task_id"] = parent
			}
			writeJSON(w, 201, answer)
			return
		}
		writeJSON(w, 200, map[string]any{"access_token": "agent-token", "token_type": "Bearer", "expires_in": 3600})
	}
	ctx := context.Background()

	client, _ := newTestClient(t, handler, WithAccessToken("agent-token"))
	task, err := client.Jit.CreateTask(ctx, CreateTaskParams{Name: "Fetch the report", ParentTaskID: "task_parent"})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	if bodies[0]["parent_task_id"] != "task_parent" || bodies[0]["name"] != "Fetch the report" {
		t.Errorf("body = %v", bodies[0])
	}
	if task.ParentTaskID != "task_parent" || task.TaskID != "task_child" || task.Raw["parent_task_id"] != "task_parent" {
		t.Errorf("task = %+v", task)
	}

	// Without a parent the member is not sent, and the answer has none.
	task, err = client.Jit.CreateTask(ctx, CreateTaskParams{Name: "Top task"})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	if _, sent := bodies[1]["parent_task_id"]; sent || task.ParentTaskID != "" {
		t.Errorf("body = %v, task = %+v", bodies[1], task)
	}

	// The JIT context takes the parent and exposes the answer's value.
	agent, _ := newTestAgent(t, handler)
	jit, err := NewJITContext(agent)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := jit.CreateTask(ctx, CreateTaskParams{Name: "Step", ParentTaskID: "task_parent"}); err != nil {
		t.Fatalf("JITContext.CreateTask: %v", err)
	}
	if last := bodies[len(bodies)-1]; last["parent_task_id"] != "task_parent" {
		t.Errorf("body = %v", last)
	}
	if jit.ParentTaskID() != "task_parent" || jit.TaskID() != "task_child" {
		t.Errorf("context: task %q, parent %q", jit.TaskID(), jit.ParentTaskID())
	}
	if err := jit.CompleteTask(ctx); err != nil {
		t.Fatal(err)
	}
	if jit.ParentTaskID() != "" || jit.TaskID() != "" {
		t.Errorf("after the task ended: task %q, parent %q", jit.TaskID(), jit.ParentTaskID())
	}
}
