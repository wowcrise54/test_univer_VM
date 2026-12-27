import { TaskWorkspace } from "../features/tasks/TaskWorkspace.jsx";
import { TaskWorkspaceBoundary } from "../features/tasks/TaskWorkspaceBoundary.jsx";

export function TasksPage(props) {
  const routed = props.search != null;
  const selectedTaskId = routed
    ? new URLSearchParams(props.search).get("task")
    : props.selectedTaskId;
  const selectTask = (id) => {
    props.setSelectedTaskId(id);
    if (!routed) return;
    const params = new URLSearchParams(props.search);
    if (id) params.set("task", id);
    else params.delete("task");
    props.onNavigate(params.size ? "/tasks?" + params : "/tasks", {
      preservePage: true,
    });
  };
  return (
    <TaskWorkspaceBoundary
      taskId={selectedTaskId}
      onReturn={() => selectTask(null)}
    >
      <TaskWorkspace
        {...props}
        selectedTaskId={selectedTaskId}
        setSelectedTaskId={selectTask}
        linkedTaskId={routed ? selectedTaskId : null}
      />
    </TaskWorkspaceBoundary>
  );
}
